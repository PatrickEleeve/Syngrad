import FlchainFormal.Params
import FlchainFormal.Rewards

/-!
# Per-commitment collateral and the task-admission safety inequality

Verified against commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469`
(branch `fix/math-audit-findings`, runtime spec 52 / FL protocol 13). Line
numbers below refer to that commit.

Rechecked against runtime spec 54 / FL protocol 13 at `91bc0ea` (the chain
sources are unchanged since `b4a5dee`). The four transcribed functions are
byte-identical to `22d75cf` and the runtime constants have the same values.
Spec 53 and 54 change two things around them, covered in section 6: the
anomaly re-audit now locks collateral when none is held (closing the spec 52
break in `Spec52/Lifecycle.lean`, re-proved in `Lifecycle.lean`), and a
commitment earns either the full base reward or nothing (full-base escrow
precheck and the ADR 0088 reward kill switch).

Sources transcribed here:

* `chain/pallets/task-registry/src/lib.rs:2179-2213` `ensure_economically_deterred`
* `chain/pallets/task-registry/src/lib.rs:2221-2234` `commitment_collateral`
* `chain/pallets/fl-pow/src/lib.rs:3595-3620` `lock_commitment_collateral`
* `chain/pallets/fl-pow/src/lib.rs:3622-3649` `settle_commitment_collateral`
* `chain/runtime/src/lib.rs:596-609` (bond, margin, audit probability, slash,
  reward mirror, `AllowUnpricedTasks`), `:47` (`Balance = u128`), `:1040`.

## What is proved

1. `commitment_collateral` returns exactly the least `K` with
   `P_bps * 100 * K >= margin_x100 * max(C * 10_000, R * (10_000 - P_bps))`
   (`commitmentCollateral_isLeast`), with the `checked_*` overflow behaviour
   modelled against `u128::MAX`.
2. A single-commitment game in which full fabrication is strictly worse than
   honest work when the true cost is at most the declared cost and
   `margin >= 100` (`fabrication_strictly_worse`), together with the exact
   break-even condition (`fab_lt_honest_iff`) and what a margin above 1 buys
   (`margin_tolerates_underdeclared_cost`,
   `margin_gt_two_robust_to_reward_discount`).
3. N-independence for any joint audit distribution with the right marginals
   (`linearity_of_expectation`, `honest_maximizes_total`,
   `any_fabrication_strictly_loses`).
4. Break theorems (machine-checked counterexamples): under-declared cost,
   zero / partial detection (the only one that is profitable outright), the
   unpriced-task bypass, honest work being individually irrational on
   admissible tasks, and the bond-only concurrency gap. The trailing
   `saturated_into` is shown to be a latent hazard only.
5. The bond inequality at runtime constants and the largest admissible `C`.
6. Spec 54: the reward a commitment is credited is `R` or zero, so the
   section 2 deterrence results apply to it unchanged; while rewards are
   halted, fabrication loses exactly the expected forfeit
   (`spec54_fabrication_never_beats_abstaining`, `halted_fabrication_loses`).

## What the model does NOT cover (read before citing any theorem)

* **Probabilities are parameters.** `P`, the caught probability `d` and the
  withheld probability `w` are basis-point inputs. Nothing here proves that
  the VRF selection has marginal `P`, that a fabricated commitment that is
  selected is caught, or that the audit committee is honest.
* **Only full fabrication is a strategy.** Partial cheating (skipping `j` of
  `k` steps), within-epsilon drift and committee collusion appear only through
  the abstract caught probability `d` in section 4.
* **Honest workers never fail an audit and are never withheld** in sections
  2 and 3. The effect of a false FAIL rate is isolated in `honestPayoffFP`
  only; an honest contribution withheld by an INCONCLUSIVE audit is not
  modelled.
* **One-shot payoffs.** Loss of future earnings, reputation or registration
  after a FAIL is not priced; it would only add to the fabricator's loss.
* **Capital and time are free.** The opportunity cost of locking `K`
  (docs/OPEN_ISSUES_2026-11-12.md section 1), reward maturity delay, fees and
  discounting are not modelled.
* **The bond slash is an abstract non-negative loss `S`.** Its schedule
  (10% + 2.5% per offence, cap 80% of what remains, same-epoch merging) is
  not transcribed. Safety theorems hold for every `S >= 0`; break theorems
  say which `S` they use.
* **Rewards are `R` or zero.** The live quality factor is represented only by
  the separate honest/fabricator rewards `rh`, `rf <= R` of
  `fab_lt_honest_iff_gen`.
* **Storage and lifecycle are abstracted.** `Tasks::get(task_id)?`,
  `reserve_named`, the `CommitmentCollaterals` map and the settle paths are
  not modelled; the Lean functions take the task's declared cost directly.
  Whether the "selected but no audit slot" release path
  (`fl-pow/src/lib.rs:3752`) is reachable was not established; it enters only
  as the parameter `w`.
* **Sybil identities, reputation and the Inactivity slash** are out of scope.
  Abstaining is given payoff zero.
-/

namespace FlchainFormal.Collateral

open FlchainFormal.Params

/-! ## 0. Constants not present in `Params.lean` -/

/-- `EconomicSafetyMarginX100 = ConstU32<300>`
(`chain/runtime/src/lib.rs:600`): lambda = 3, scaled by 100. -/
def marginX100 : Nat := 300

/-- `u128::MAX`. Runtime balances are `u128`
(`chain/runtime/src/lib.rs:47`, `pub type Balance = u128`). -/
def u128Max : Nat := 340282366920938463463374607431768211455

theorem u128Max_eq : u128Max = 2 ^ 128 - 1 := by decide

/-- Largest loss one audit failure can take from a worker holding exactly
`MinWorkerBond`: the whole bond. This is deliberately more than the coded cap
(`slashCapBps` = 80% of what remains, `rewards/src/slashing.rs:91`), so a
break theorem that survives it survives every coded bond slash for a
minimum-bond worker. -/
def wholeMinBond : Nat := minWorkerBond

/-- First-offence bond slash for a minimum-bond worker:
`AuditFailureSlashBps * MinWorkerBond / 10_000 = 1_500`. -/
def firstOffenceSlash : Nat := auditFailureSlashBps * minWorkerBond / bpsDenom

theorem firstOffenceSlash_eq : firstOffenceSlash = 1500 := by decide

/-! ## 1. Transcription of the Rust arithmetic -/

/-- `u128::checked_mul`: `None` on overflow past `u128::MAX`. Arguments are
assumed to be `u128` values already. Call sites:
`chain/pallets/task-registry/src/lib.rs:2196-2203` and `:2227-2231`. -/
def checkedMul (a b : Nat) : Option Nat :=
  if a * b ≤ u128Max then some (a * b) else none

/-- `u128::checked_add`: `None` on overflow past `u128::MAX`. Call site:
`chain/pallets/task-registry/src/lib.rs:2232`. -/
def checkedAdd (a b : Nat) : Option Nat :=
  if a + b ≤ u128Max then some (a + b) else none

/-- `SaturatedConversion::saturated_into` from `u128` into an unsigned
balance type of `bits` bits: values above the maximum are clamped, silently.
Call sites: `chain/pallets/task-registry/src/lib.rs:2233` (collateral into
`BalanceOf<T>`) and `:2187` (bond into `u128`). At runtime `bits = 128`
(`chain/runtime/src/lib.rs:47`), where both are the identity. -/
def saturatedInto (bits x : Nat) : Nat := min x (2 ^ bits - 1)

/-- `commitment_collateral`
(`chain/pallets/task-registry/src/lib.rs:2221-2234`), without the storage
lookup and without the final `saturated_into` (see
`commitmentCollateralBalance`).

Arguments: `P` = `AuditProbabilityBps` (bps out of 10_000), `m` =
`EconomicSafetyMarginX100` (margin times 100), `R` =
`MaxRewardPerCommitment`, `C` = `task.expected_round_cost`.

Rounding: ceiling division `(numerator + (denominator - 1)) / denominator`,
i.e. rounded UP, in the chain's favour. Overflow: every `checked_mul` /
`checked_add` returns `None` (fail closed; the caller rejects the commitment
with `InsufficientCommitmentCollateral`, `fl-pow/src/lib.rs:3602`).
`P = 0` or `P > 10_000` also returns `None`. `10_000 - P` and
`denominator - 1` cannot underflow on the path that reaches them. -/
def commitmentCollateral (P m R C : Nat) : Option Nat :=
  if P = 0 ∨ 10000 < P then none
  else
    (checkedMul C 10000).bind fun cost =>
    (checkedMul R (10000 - P)).bind fun reward =>
    (checkedMul m (max cost reward)).bind fun numerator =>
    (checkedMul P 100).bind fun denominator =>
    (checkedAdd numerator (denominator - 1)).bind fun s =>
    some (s / denominator)

/-- `commitment_collateral` including its last line,
`Some(amount.saturated_into())` (`task-registry/src/lib.rs:2233`), for a
balance type of `bits` bits. Saturating, NOT checked: a value that does not
fit is clamped instead of failing closed. -/
def commitmentCollateralBalance (bits P m R C : Nat) : Option Nat :=
  (commitmentCollateral P m R C).map (saturatedInto bits)

/-- Result of `ensure_economically_deterred`. `roundCostRequired` and
`insufficientBond` are the two `Error<T>` variants the function can return
(`task-registry/src/lib.rs:2184`, `:2192`, `:2207`, `:2210`). -/
inductive Admission where
  | ok
  | roundCostRequired
  | insufficientBond
  deriving DecidableEq, Repr

/-- The inner `checked` closure of `ensure_economically_deterred`
(`chain/pallets/task-registry/src/lib.rs:2194-2205`): returns
`(deterrent, required)` or `None` on any `u128` overflow. No division, so no
rounding. `B` = `MinWorkerBond`, `f` = `AuditFailureSlashBps`. -/
def deterrentRequired (B P f m R C : Nat) : Option (Nat × Nat) :=
  (checkedMul B P).bind fun d1 =>
  (checkedMul d1 f).bind fun d2 =>
  (checkedMul d2 100).bind fun deterrent =>
  (checkedMul C 10000).bind fun cost =>
  (checkedMul R (10000 - P)).bind fun reward =>
  (checkedMul m (max cost reward)).bind fun r1 =>
  (checkedMul r1 10000).bind fun req =>
  some (deterrent, req)

/-- `ensure_economically_deterred`
(`chain/pallets/task-registry/src/lib.rs:2179-2213`).

`allowUnpriced` is the `AllowUnpriced` storage value
(`task-registry/src/lib.rs:543`, default `Config::AllowUnpricedTasks` =
`false` at `runtime/src/lib.rs:609`, overridable by genesis at
`task-registry/src/lib.rs:657`). A declared cost of zero returns BEFORE any
arithmetic. Otherwise the comparison is `deterrent >= required`
(non-strict), and overflow fails closed. The bond is read with
`saturated_into::<u128>()` (`:2187`), the identity for a `u128` balance. -/
def ensureEconomicallyDeterred (allowUnpriced : Bool) (B P f m R C : Nat) : Admission :=
  if C = 0 then (if allowUnpriced then .ok else .roundCostRequired)
  else if ¬ (P ≤ 10000 ∧ f ≤ 10000) then .insufficientBond
  else match deterrentRequired B P f m R C with
    | none => .insufficientBond
    | some (deterrent, req) => if req ≤ deterrent then .ok else .insufficientBond

/-! ### Unbounded specification -/

/-- Right-hand side of the collateral inequality:
`margin_x100 * max(C * 10_000, R * (10_000 - P_bps))`. -/
def required (P m R C : Nat) : Nat := m * max (C * 10000) (R * (10000 - P))

/-- `K` is sufficient collateral: `P_bps * 100 * K >= required`. In real
units this is `P * K >= lambda * max(C, (1 - P) * R)`. -/
def Sufficient (P m R C K : Nat) : Prop := required P m R C ≤ P * 100 * K

/-- The ceiling division of `commitment_collateral` in unbounded `Nat`. -/
def collateralNat (P m R C : Nat) : Nat :=
  (required P m R C + (P * 100 - 1)) / (P * 100)

/-- The bond inequality as coded (`task-registry/src/lib.rs:2208-2211`),
in unbounded `Nat`: `B * P * f * 100 >= m * max(C*10^4, R*(10^4 - P)) * 10^4`,
i.e. `P * f * B >= lambda * max(C, (1 - P) * R)` in real units. -/
def BondInequality (B P f m R C : Nat) : Prop :=
  required P m R C * 10000 ≤ B * P * f * 100

/-! ### Ceiling division -/

theorem ceilDiv_sufficient (n d : Nat) (hd : 0 < d) : n ≤ d * ((n + (d - 1)) / d) := by
  have h1 := Nat.div_add_mod (n + (d - 1)) d
  have h2 := Nat.mod_lt (n + (d - 1)) hd
  omega

theorem ceilDiv_least (n d k : Nat) (hd : 0 < d) (h : n ≤ d * k) : (n + (d - 1)) / d ≤ k := by
  have : (n + (d - 1)) / d < k + 1 := by
    rw [Nat.div_lt_iff_lt_mul hd, Nat.succ_mul, Nat.mul_comm k d]
    omega
  omega

/-- The unbounded ceiling is sufficient whenever `P > 0`. -/
theorem collateralNat_sufficient (P m R C : Nat) (hP : 0 < P) :
    Sufficient P m R C (collateralNat P m R C) := by
  unfold Sufficient collateralNat
  exact ceilDiv_sufficient _ _ (by omega)

/-- The unbounded ceiling is below every sufficient `K`. -/
theorem collateralNat_least (P m R C K : Nat) (hP : 0 < P) (h : Sufficient P m R C K) :
    collateralNat P m R C ≤ K := by
  unfold Sufficient at h
  unfold collateralNat
  exact ceilDiv_least _ _ _ (by omega) h

/-- Rounding is tight in both directions: one unit less than the coded
collateral is no longer sufficient, so the ceiling never over-collateralises
by a whole unit and never under-collateralises at all. -/
theorem collateralNat_rounding_tight (P m R C : Nat) (hP : 0 < P)
    (hpos : 0 < collateralNat P m R C) :
    ¬ Sufficient P m R C (collateralNat P m R C - 1) := by
  intro h
  have := collateralNat_least P m R C _ hP h
  omega

/-! ### The checked functions agree with the specification -/

theorem checkedMul_eq_some {a b x : Nat} :
    checkedMul a b = some x ↔ a * b ≤ u128Max ∧ a * b = x := by
  unfold checkedMul
  by_cases h : a * b ≤ u128Max
  · simp [h]
  · simp [h]

theorem checkedAdd_eq_some {a b x : Nat} :
    checkedAdd a b = some x ↔ a + b ≤ u128Max ∧ a + b = x := by
  unfold checkedAdd
  by_cases h : a + b ≤ u128Max
  · simp [h]
  · simp [h]

/-- Exact characterisation of when `commitment_collateral` returns `Some K`:
the probability is in `(0, 10_000]`, no intermediate overflows `u128`, and
`K` is the unbounded ceiling. -/
theorem commitmentCollateral_eq_some_iff (P m R C K : Nat) :
    commitmentCollateral P m R C = some K ↔
      (0 < P ∧ P ≤ 10000 ∧ C * 10000 ≤ u128Max ∧ R * (10000 - P) ≤ u128Max ∧
        required P m R C ≤ u128Max ∧ P * 100 ≤ u128Max ∧
        required P m R C + (P * 100 - 1) ≤ u128Max) ∧
      collateralNat P m R C = K := by
  unfold commitmentCollateral required collateralNat
  by_cases hP : P = 0 ∨ 10000 < P
  · simp only [hP, ↓reduceIte]
    constructor
    · intro h; cases h
    · intro h; omega
  · simp only [hP, ↓reduceIte, Option.bind_eq_some_iff, checkedMul_eq_some, checkedAdd_eq_some]
    constructor
    · rintro ⟨_, ⟨h1, rfl⟩, _, ⟨h2, rfl⟩, _, ⟨h3, rfl⟩, _, ⟨h4, rfl⟩, _, ⟨h5, rfl⟩, h6⟩
      exact ⟨⟨by omega, by omega, h1, h2, h3, h4, h5⟩, Option.some.inj h6⟩
    · rintro ⟨⟨_, _, h1, h2, h3, h4, h5⟩, h6⟩
      exact ⟨_, ⟨h1, rfl⟩, _, ⟨h2, rfl⟩, _, ⟨h3, rfl⟩, _, ⟨h4, rfl⟩, _, ⟨h5, rfl⟩,
        congrArg some h6⟩

/-- **Headline 1.** Whenever `commitment_collateral` returns `Some K`, that
`K` is the least collateral satisfying
`P_bps * 100 * K >= margin_x100 * max(C * 10_000, R * (10_000 - P_bps))`:
sufficient, and no smaller value is. Holds with the `u128` overflow checks
as coded (no bound hypothesis needed: overflow returns `None`). -/
theorem commitmentCollateral_isLeast (P m R C K : Nat)
    (h : commitmentCollateral P m R C = some K) :
    Sufficient P m R C K ∧ ∀ K', Sufficient P m R C K' → K ≤ K' := by
  obtain ⟨⟨hP, _⟩, rfl⟩ := (commitmentCollateral_eq_some_iff P m R C K).mp h
  exact ⟨collateralNat_sufficient P m R C hP, fun K' hK' => collateralNat_least P m R C K' hP hK'⟩

/-- Fail closed at `P = 0`: no collateral value exists, so
`lock_commitment_collateral` rejects every commitment. -/
theorem commitmentCollateral_none_of_zero_probability (m R C : Nat) :
    commitmentCollateral 0 m R C = none := by
  simp [commitmentCollateral]

/-- Fail closed above 100%. -/
theorem commitmentCollateral_none_of_probability_gt (P m R C : Nat) (hP : 10000 < P) :
    commitmentCollateral P m R C = none := by
  simp [commitmentCollateral, hP]

/-- The returned collateral always fits `u128`. -/
theorem commitmentCollateral_le_u128 (P m R C K : Nat)
    (h : commitmentCollateral P m R C = some K) : K ≤ u128Max := by
  obtain ⟨⟨_, _, _, _, _, _, h5⟩, rfl⟩ := (commitmentCollateral_eq_some_iff P m R C K).mp h
  unfold collateralNat
  exact Nat.le_trans (Nat.div_le_self _ _) h5

/-- At the runtime balance width (`u128`) the trailing `saturated_into` is
the identity, so the function as coded equals the unsaturated one. -/
theorem commitmentCollateralBalance_u128 (P m R C : Nat) :
    commitmentCollateralBalance 128 P m R C = commitmentCollateral P m R C := by
  unfold commitmentCollateralBalance
  cases h : commitmentCollateral P m R C with
  | none => rfl
  | some K =>
    have hK := commitmentCollateral_le_u128 P m R C K h
    have e : saturatedInto 128 K = K := by
      unfold saturatedInto
      rw [← u128Max_eq]
      exact Nat.min_eq_left hK
    simp [e]

/-- Runtime value for an unpriced task (`C = 0`): `K = 900`. -/
theorem runtime_collateral_unpriced :
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 0 = some 900 := by
  decide

/-- Runtime value at the largest admissible declared cost: `K = 1500`. -/
theorem runtime_collateral_max_cost :
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 125
      = some 1500 := by
  decide

example :
    Sufficient auditProbabilityBps marginX100 baseRewardPerCommitment 125 1500 ∧
      ∀ K', Sufficient auditProbabilityBps marginX100 baseRewardPerCommitment 125 K' →
        1500 ≤ K' :=
  commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_max_cost

/-- Below `C = (1 - P) * R = 75` the reward term dominates and the runtime
collateral does not depend on the declared cost at all. -/
theorem runtime_collateral_flat_below_reward_term (C : Nat) (hC : C ≤ 75) :
    collateralNat auditProbabilityBps marginX100 baseRewardPerCommitment C = 900 := by
  simp only [collateralNat, required, auditProbabilityBps, marginX100, baseRewardPerCommitment]
  omega

/-- Above the reward term the runtime collateral is exactly `12 * C`. -/
theorem runtime_collateral_linear_above_reward_term (C : Nat) (hC : 75 ≤ C) :
    collateralNat auditProbabilityBps marginX100 baseRewardPerCommitment C = 12 * C := by
  simp only [collateralNat, required, auditProbabilityBps, marginX100, baseRewardPerCommitment]
  omega

/-! ### Admission check -/

theorem deterrentRequired_eq_some_iff (B P f m R C d r : Nat) :
    deterrentRequired B P f m R C = some (d, r) ↔
      (B * P ≤ u128Max ∧ B * P * f ≤ u128Max ∧ B * P * f * 100 ≤ u128Max ∧
        C * 10000 ≤ u128Max ∧ R * (10000 - P) ≤ u128Max ∧
        required P m R C ≤ u128Max ∧ required P m R C * 10000 ≤ u128Max) ∧
      B * P * f * 100 = d ∧ required P m R C * 10000 = r := by
  unfold deterrentRequired required
  simp only [Option.bind_eq_some_iff, checkedMul_eq_some]
  constructor
  · rintro ⟨_, ⟨h1, rfl⟩, _, ⟨h2, rfl⟩, _, ⟨h3, rfl⟩, _, ⟨h4, rfl⟩, _, ⟨h5, rfl⟩,
      _, ⟨h6, rfl⟩, _, ⟨h7, rfl⟩, h8⟩
    have := Option.some.inj h8
    exact ⟨⟨h1, h2, h3, h4, h5, h6, h7⟩, congrArg Prod.fst this, congrArg Prod.snd this⟩
  · rintro ⟨⟨h1, h2, h3, h4, h5, h6, h7⟩, rfl, rfl⟩
    exact ⟨_, ⟨h1, rfl⟩, _, ⟨h2, rfl⟩, _, ⟨h3, rfl⟩, _, ⟨h4, rfl⟩, _, ⟨h5, rfl⟩,
      _, ⟨h6, rfl⟩, _, ⟨h7, rfl⟩, rfl⟩

/-- Exact characterisation of admission for a priced task (`C > 0`): both
rates are at most 100%, nothing overflows `u128`, and the bond inequality
holds (non-strictly). -/
theorem ensureEconomicallyDeterred_ok_iff (a : Bool) (B P f m R C : Nat) (hC : 0 < C) :
    ensureEconomicallyDeterred a B P f m R C = .ok ↔
      P ≤ 10000 ∧ f ≤ 10000 ∧
      (B * P ≤ u128Max ∧ B * P * f ≤ u128Max ∧ B * P * f * 100 ≤ u128Max ∧
        C * 10000 ≤ u128Max ∧ R * (10000 - P) ≤ u128Max ∧
        required P m R C ≤ u128Max ∧ required P m R C * 10000 ≤ u128Max) ∧
      BondInequality B P f m R C := by
  unfold ensureEconomicallyDeterred BondInequality
  have hC' : C ≠ 0 := by omega
  simp only [hC', ↓reduceIte]
  by_cases hPf : P ≤ 10000 ∧ f ≤ 10000
  · rw [ite_eq_right_of_eq_false _ _ (eq_false (not_not_intro hPf))]
    cases hdr : deterrentRequired B P f m R C with
    | none =>
      constructor
      · intro h; cases h
      · rintro ⟨_, _, hb, _⟩
        have := (deterrentRequired_eq_some_iff B P f m R C _ _).mpr ⟨hb, rfl, rfl⟩
        rw [hdr] at this
        cases this
    | some pr =>
      obtain ⟨d, r⟩ := pr
      obtain ⟨hb, rfl, rfl⟩ := (deterrentRequired_eq_some_iff B P f m R C d r).mp hdr
      constructor
      · intro h
        by_cases hle : required P m R C * 10000 ≤ B * P * f * 100
        · exact ⟨hPf.1, hPf.2, hb, hle⟩
        · simp [hle] at h
      · rintro ⟨_, _, _, hle⟩
        simp [hle]
  · rw [ite_eq_left_of_eq_true _ _ (eq_true hPf)]
    constructor
    · intro h; cases h
    · rintro ⟨h1, h2, _⟩
      exact absurd ⟨h1, h2⟩ hPf

/-- Every admitted priced task has a well-defined collateral: the
`commitment_collateral` arithmetic cannot overflow on a task that passed
`ensure_economically_deterred` (same constants, positive margin), and the
value is the least sufficient one. So admission never strands a priced task
whose commitments are all rejected for `InsufficientCommitmentCollateral`
on arithmetic grounds. -/
theorem admitted_task_has_collateral (a : Bool) (B P f m R C : Nat) (hC : 0 < C) (hm : 0 < m)
    (h : ensureEconomicallyDeterred a B P f m R C = .ok) :
    ∃ K, commitmentCollateral P m R C = some K ∧ Sufficient P m R C K ∧
      ∀ K', Sufficient P m R C K' → K ≤ K' := by
  obtain ⟨hP, _, ⟨_, _, _, b4, b5, b6, b7⟩, hle⟩ :=
    (ensureEconomicallyDeterred_ok_iff a B P f m R C hC).mp h
  have hreq : 0 < required P m R C := by
    unfold required
    exact Nat.mul_pos hm (by omega)
  have hP0 : 0 < P := by
    apply Nat.pos_of_ne_zero
    intro h0
    subst h0
    unfold BondInequality at hle
    rw [Nat.mul_zero, Nat.zero_mul, Nat.zero_mul] at hle
    omega
  have hsome : commitmentCollateral P m R C = some (collateralNat P m R C) := by
    refine (commitmentCollateral_eq_some_iff P m R C _).mpr ⟨⟨hP0, hP, b4, b5, b6, ?_, ?_⟩, rfl⟩
    · unfold u128Max; omega
    · unfold u128Max at b7 ⊢; omega
  exact ⟨_, hsome, commitmentCollateral_isLeast P m R C _ hsome⟩

example : ∃ K,
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 125 = some K ∧
    Sufficient auditProbabilityBps marginX100 baseRewardPerCommitment 125 K ∧
    ∀ K', Sufficient auditProbabilityBps marginX100 baseRewardPerCommitment 125 K' → K ≤ K' :=
  admitted_task_has_collateral false minWorkerBond auditProbabilityBps auditFailureSlashBps
    marginX100 baseRewardPerCommitment 125 (by decide) (by decide) (by decide)

/-- On every admitted priced task the collateral is at most the bond `B`
the admission check was run against: the bond inequality with `f <= 100%`
makes `B` itself a sufficient collateral, and the coded value is the least
one. -/
theorem admitted_collateral_le_bond (a : Bool) (B P f m R C : Nat) (hC : 0 < C) (hm : 0 < m)
    (h : ensureEconomicallyDeterred a B P f m R C = .ok) :
    ∃ K, commitmentCollateral P m R C = some K ∧ K ≤ B := by
  obtain ⟨K, hK, _, hleast⟩ := admitted_task_has_collateral a B P f m R C hC hm h
  obtain ⟨_, hf, _, hle⟩ := (ensureEconomicallyDeterred_ok_iff a B P f m R C hC).mp h
  refine ⟨K, hK, hleast B ?_⟩
  unfold BondInequality at hle
  unfold Sufficient
  have h1 : B * P * f * 100 ≤ B * P * 10000 * 100 :=
    Nat.mul_le_mul_right 100 (Nat.mul_le_mul_left (B * P) hf)
  have e : B * P * 10000 * 100 = P * 100 * B * 10000 := by ac_rfl
  rw [e] at h1
  exact Nat.le_of_mul_le_mul_right (Nat.le_trans hle h1) (by decide)

/-- Consequently the trailing `saturated_into` cannot clamp the collateral
of an admitted priced task for ANY balance width that can hold the bond. -/
theorem saturation_unreachable_for_admitted_priced_task (bits : Nat) (a : Bool)
    (B P f m R C : Nat) (hC : 0 < C) (hm : 0 < m) (hB : B ≤ 2 ^ bits - 1)
    (h : ensureEconomicallyDeterred a B P f m R C = .ok) :
    commitmentCollateralBalance bits P m R C = commitmentCollateral P m R C := by
  obtain ⟨K, hK, hKB⟩ := admitted_collateral_le_bond a B P f m R C hC hm h
  unfold commitmentCollateralBalance saturatedInto
  rw [hK]
  simp only [Option.map_some]
  congr 1
  omega

/-! ## 2. The single-commitment game

All payoffs are multiplied by `10_000` so that basis-point probabilities stay
integral. A worker with one commitment on a task with reward `R` and true
honest cost `c` chooses between:

* **honest**: pay `c`, earn the reward (collateral locked and returned);
* **full fabrication**: pay nothing; with probability `d` bps the commitment
  is caught (forfeit the collateral `K`, lose a further `S >= 0` from the
  bond, earn nothing); with probability `w` bps the contribution is withheld
  with no penalty (the INCONCLUSIVE / dropped-audit release path,
  `fl-pow/src/lib.rs:3151`, `:3752`); otherwise it is paid;
* **abstain**: payoff zero.

The intended design point is `d = P`, `w = 0`: every selected fabrication is
caught. That is an assumption about the audit, not something proved here. -/

/-- Honest expected payoff times `10_000`: reward `r` minus true cost `c`.
Assumes an honest commitment never fails an audit and is never withheld. -/
def honestPayoff (r c : Nat) : Int := 10000 * ((r : Int) - (c : Int))

/-- Full-fabrication expected payoff times `10_000`: paid `r` with
probability `10_000 - d - w` bps, loses `K + S` with probability `d` bps.
The truncated subtraction `10000 - d - w` mirrors the Rust
`10_000 - probability` and is exact when `d + w <= 10_000`. -/
def fabPayoffGen (d w r K S : Nat) : Int :=
  (((10000 - d - w) * r : Nat) : Int) - ((d * (K + S) : Nat) : Int)

/-- Design-point fabrication payoff: caught exactly when selected
(`d = P`, `w = 0`), collateral only (`S = 0`). -/
def fabPayoff (P R K : Nat) : Int := fabPayoffGen P 0 R K 0

/-- Most general comparison: honest reward `rh`, fabricator's reward `rf`. -/
theorem fab_lt_honest_iff_gen (d w rf rh K S c : Nat) :
    fabPayoffGen d w rf K S < honestPayoff rh c ↔
      10000 * c + (10000 - d - w) * rf < d * (K + S) + 10000 * rh := by
  unfold fabPayoffGen honestPayoff
  omega

theorem honest_lt_fab_iff_gen (d w rf rh K S c : Nat) :
    honestPayoff rh c < fabPayoffGen d w rf K S ↔
      d * (K + S) + 10000 * rh < 10000 * c + (10000 - d - w) * rf := by
  unfold fabPayoffGen honestPayoff
  omega

theorem split_bps (d w R : Nat) (h : d + w ≤ 10000) :
    (10000 - d - w) * R + (d + w) * R = 10000 * R := by
  rw [← Nat.add_mul]
  congr 1
  omega

/-- **Exact break-even condition** (equal rewards). Fabrication is strictly
worse than honesty exactly when the true cost is below the expected loss
`d * (K + S)` plus the expected forgone reward `(d + w) * R`. Every safety
and break theorem below is a corollary of this equivalence. -/
theorem fab_lt_honest_iff (d w R K S c : Nat) (h : d + w ≤ 10000) :
    fabPayoffGen d w R K S < honestPayoff R c ↔
      10000 * c < d * (K + S) + (d + w) * R := by
  rw [fab_lt_honest_iff_gen]
  have := split_bps d w R h
  omega

/-- Fabrication strictly beats honesty exactly when the true cost exceeds
the expected loss plus expected forgone reward. -/
theorem honest_lt_fab_iff (d w R K S c : Nat) (h : d + w ≤ 10000) :
    honestPayoff R c < fabPayoffGen d w R K S ↔
      d * (K + S) + (d + w) * R < 10000 * c := by
  rw [honest_lt_fab_iff_gen]
  have := split_bps d w R h
  omega

/-- The worker is exactly indifferent on the boundary. -/
theorem fab_eq_honest_iff (d w R K S c : Nat) (h : d + w ≤ 10000) :
    fabPayoffGen d w R K S = honestPayoff R c ↔
      10000 * c = d * (K + S) + (d + w) * R := by
  unfold fabPayoffGen honestPayoff
  have := split_bps d w R h
  omega

theorem suff_cost {P m R C K : Nat} (h : Sufficient P m R C K) :
    m * (C * 10000) ≤ 100 * (P * K) := by
  unfold Sufficient required at h
  have h1 : m * (C * 10000) ≤ m * max (C * 10000) (R * (10000 - P)) :=
    Nat.mul_le_mul_left m (Nat.le_max_left _ _)
  have h2 : P * 100 * K = 100 * (P * K) := by rw [Nat.mul_comm P 100, Nat.mul_assoc]
  omega

theorem suff_reward {P m R C K : Nat} (h : Sufficient P m R C K) :
    m * (R * (10000 - P)) ≤ 100 * (P * K) := by
  unfold Sufficient required at h
  have h1 : m * (R * (10000 - P)) ≤ m * max (C * 10000) (R * (10000 - P)) :=
    Nat.mul_le_mul_left m (Nat.le_max_right _ _)
  have h2 : P * 100 * K = 100 * (P * K) := by rw [Nat.mul_comm P 100, Nat.mul_assoc]
  omega

/-- **What the margin buys, part 1 (cost).** With sufficient collateral,
fabrication stays strictly worse than honesty for every true cost `c` up to
`lambda * C` (`100 * c <= m * C`), for any extra bond loss `S`. At
`lambda = 3` the declared cost may understate the true cost by a factor of
three. Assumes: audit marginal exactly `P > 0`, a selected fabrication is
always caught, equal rewards `R > 0`. -/
theorem margin_tolerates_underdeclared_cost (P m R C K c S : Nat)
    (hP0 : 0 < P) (hP : P ≤ 10000) (hR : 0 < R) (hmc : 100 * c ≤ m * C)
    (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 R K S < honestPayoff R c := by
  rw [fab_lt_honest_iff P 0 R K S c (by omega)]
  have h1 := suff_cost hK
  have e : m * (C * 10000) = m * C * 10000 := (Nat.mul_assoc m C 10000).symm
  have h3 : 0 < P * R := Nat.mul_pos hP0 hR
  rw [Nat.mul_add, Nat.add_zero]
  omega

/-- At runtime constants (`lambda = 3`, declared `C = 125`, `K = 1500`) a
true cost of `375 = 3 * 125` is still deterred, on collateral alone. -/
example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0
    < honestPayoff baseRewardPerCommitment 375 :=
  margin_tolerates_underdeclared_cost auditProbabilityBps marginX100 baseRewardPerCommitment
    125 1500 375 0 (by decide) (by decide) (by decide) (by decide)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_max_cost).1

/-- **Headline 2.** Full fabrication has strictly lower expected payoff than
honest work whenever the true cost is at most the declared cost (`c <= C`),
`margin >= 100` (lambda >= 1), the collateral is sufficient, `0 < P <= 100%`
and the reward is positive. Holds for every additional bond loss `S >= 0`.

Assumptions carried by the model, not by the hypotheses: a selected
fabrication is always caught (`d = P`, `w = 0`); an honest commitment always
passes and is paid the same `R`; locking `K` is free. -/
theorem fabrication_strictly_worse (P m R C K c S : Nat)
    (hP0 : 0 < P) (hP : P ≤ 10000) (hR : 0 < R) (hm : 100 ≤ m) (hc : c ≤ C)
    (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 R K S < honestPayoff R c :=
  margin_tolerates_underdeclared_cost P m R C K c S hP0 hP hR (Nat.mul_le_mul hm hc) hK

/-- The same statement for the value the chain actually computes. -/
theorem fabrication_strictly_worse_as_coded (P m R C K c S : Nat)
    (hR : 0 < R) (hm : 100 ≤ m) (hc : c ≤ C)
    (hK : commitmentCollateral P m R C = some K) :
    fabPayoffGen P 0 R K S < honestPayoff R c := by
  obtain ⟨⟨hP0, hP, _⟩, _⟩ := (commitmentCollateral_eq_some_iff P m R C K).mp hK
  exact fabrication_strictly_worse P m R C K c S hP0 hP hR hm hc
    (commitmentCollateral_isLeast P m R C K hK).1

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0
    < honestPayoff baseRewardPerCommitment 125 :=
  fabrication_strictly_worse_as_coded auditProbabilityBps marginX100 baseRewardPerCommitment
    125 1500 125 0 (by decide) (by decide) (Nat.le_refl _) runtime_collateral_max_cost

/-- The strictness hypothesis `0 < R` cannot be dropped at `lambda = 1`:
with no reward the least sufficient collateral leaves the worker exactly
indifferent (`P = 25%`, `C = c = 1`, `K = 4`). -/
theorem tie_without_reward_at_margin_one :
    commitmentCollateral 2500 100 0 1 = some 4 ∧ fabPayoff 2500 0 4 = honestPayoff 0 1 := by
  decide

/-- Exact size of the gap (times 100): honest minus fabrication is at least
`required + 100 * P * R - 100 * 10_000 * c`. In real units:
`honest - fab >= lambda * max(C, (1-P) R) + P * R - c`. -/
theorem margin_slack (P m R C K c S : Nat) (hP : P ≤ 10000) (hK : Sufficient P m R C K) :
    (required P m R C : Int) + 100 * ((P * R : Nat) : Int) - 100 * 10000 * (c : Int)
      ≤ 100 * (honestPayoff R c - fabPayoffGen P 0 R K S) := by
  unfold Sufficient at hK
  unfold honestPayoff fabPayoffGen
  have h2 : P * 100 * K = 100 * (P * K) := by rw [Nat.mul_comm P 100, Nat.mul_assoc]
  have h3 := split_bps P 0 R (by omega)
  rw [Nat.add_zero] at h3
  rw [Nat.mul_add]
  omega

/-- **What the margin buys, part 2 (reward).** With `lambda > 2`
(`margin > 200`; the runtime uses 300) fabrication stays strictly worse even
when the honest worker's reward `rh` is discounted arbitrarily, down to zero,
while the fabricator would be paid any `rf <= R`. So the result does not
depend on the quality factor treating honest work at least as well as
fabricated work. Requires truthful cost (`c <= C`), `P < 100%`, `R > 0`. -/
theorem margin_gt_two_robust_to_reward_discount (P m R C K c S rh rf : Nat)
    (hP : P < 10000) (hR : 0 < R) (hm : 200 < m) (hc : c ≤ C) (hrf : rf ≤ R)
    (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 rf K S < honestPayoff rh c := by
  rw [fab_lt_honest_iff_gen]
  have hK' : required P m R C ≤ 100 * (P * K) := by
    unfold Sufficient at hK
    rw [Nat.mul_comm P 100, Nat.mul_assoc] at hK
    exact hK
  unfold required at hK'
  have h201 : 201 * max (C * 10000) (R * (10000 - P))
      ≤ m * max (C * 10000) (R * (10000 - P)) := Nat.mul_le_mul_right _ hm
  have hb : (10000 - P) * rf ≤ R * (10000 - P) := by
    rw [Nat.mul_comm R]
    exact Nat.mul_le_mul_left _ hrf
  have hbpos : 0 < R * (10000 - P) := Nat.mul_pos hR (by omega)
  rw [Nat.mul_add, Nat.sub_zero]
  omega

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0
    < honestPayoff 0 125 :=
  margin_gt_two_robust_to_reward_discount auditProbabilityBps marginX100
    baseRewardPerCommitment 125 1500 125 0 0 baseRewardPerCommitment (by decide) (by decide)
    (by decide) (Nat.le_refl _) (Nat.le_refl _)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_max_cost).1

/-- The bound `lambda > 2` in the previous theorem is not slack that can be
dropped to `lambda >= 1`: at `lambda = 1` (collateral only, `S = 0`), a
truthful cost `C = c = 125` and an honest reward discounted to zero,
fabrication is strictly better than honesty. -/
theorem margin_one_not_robust_to_reward_discount :
    commitmentCollateral 2500 100 100 125 = some 500 ∧
      honestPayoff 0 125 < fabPayoffGen 2500 0 100 500 0 := by
  decide

/-- Fabrication never beats abstaining: whatever the true cost and whatever
cost the creator declared, the reward term of the collateral makes the
fabricator's expected payoff non-positive (`lambda >= 1`). -/
theorem fabrication_never_beats_abstaining (P m R C K S rf : Nat)
    (hm : 100 ≤ m) (hrf : rf ≤ R) (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 rf K S ≤ 0 := by
  unfold fabPayoffGen
  have h1 := suff_reward hK
  have h2 : 100 * (R * (10000 - P)) ≤ m * (R * (10000 - P)) := Nat.mul_le_mul_right _ hm
  have hb : (10000 - P) * rf ≤ R * (10000 - P) := by
    rw [Nat.mul_comm R]
    exact Nat.mul_le_mul_left _ hrf
  rw [Nat.mul_add, Nat.sub_zero]
  omega

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 wholeMinBond ≤ 0 :=
  fabrication_never_beats_abstaining auditProbabilityBps marginX100 baseRewardPerCommitment
    125 1500 wholeMinBond baseRewardPerCommitment (by decide) (Nat.le_refl _)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_max_cost).1

/-- Strictly negative once `lambda > 1`, `R > 0` and `P < 100%`. -/
theorem fabrication_strictly_loses_money (P m R C K S rf : Nat)
    (hP : P < 10000) (hR : 0 < R) (hm : 100 < m) (hrf : rf ≤ R)
    (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 rf K S < 0 := by
  unfold fabPayoffGen
  have h1 := suff_reward hK
  have h2 : 101 * (R * (10000 - P)) ≤ m * (R * (10000 - P)) := Nat.mul_le_mul_right _ hm
  have hb : (10000 - P) * rf ≤ R * (10000 - P) := by
    rw [Nat.mul_comm R]
    exact Nat.mul_le_mul_left _ hrf
  have hbpos : 0 < R * (10000 - P) := Nat.mul_pos hR (by omega)
  rw [Nat.mul_add, Nat.sub_zero]
  omega

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 900 0 < 0 :=
  fabrication_strictly_loses_money auditProbabilityBps marginX100 baseRewardPerCommitment
    0 900 0 baseRewardPerCommitment (by decide) (by decide) (by decide) (Nat.le_refl _)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_unpriced).1

/-- Whenever honest work at least breaks even (`c <= R`), fabrication is
strictly worse than honesty for ANY declared cost, truthful or not, and on
unpriced tasks too: the reward term of the collateral is enough. So an
under-declared cost or the unpriced bypass can favour fabrication only where
honest work already loses money. Requires `lambda > 1`, `R > 0`, `P < 100%`. -/
theorem fabrication_worse_whenever_honest_work_pays (P m R C K S c : Nat)
    (hP : P < 10000) (hR : 0 < R) (hm : 100 < m) (hc : c ≤ R)
    (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 R K S < honestPayoff R c := by
  have h1 := fabrication_strictly_loses_money P m R C K S R hP hR hm (Nat.le_refl _) hK
  have h2 : 0 ≤ honestPayoff R c := by
    unfold honestPayoff
    omega
  omega

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 900 0
    < honestPayoff baseRewardPerCommitment 100 :=
  fabrication_worse_whenever_honest_work_pays auditProbabilityBps marginX100
    baseRewardPerCommitment 0 900 0 100 (by decide) (by decide) (by decide) (by decide)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_unpriced).1

/-- Fabrication is profitable OUTRIGHT (beats abstaining) exactly when the
expected loss is below the expected reward. This, not the comparison with
honest work, is the test for a self-financing attack. -/
theorem fab_pos_iff (d w R K S : Nat) :
    0 < fabPayoffGen d w R K S ↔ d * (K + S) < (10000 - d - w) * R := by
  unfold fabPayoffGen
  omega

/-- Honest work loses money exactly when the true cost exceeds the reward. -/
theorem honest_negative_iff (R c : Nat) : honestPayoff R c < 0 ↔ R < c := by
  unfold honestPayoff
  omega

/-- Runtime break-even, collateral only, at the largest admissible declared
cost (`C = 125`, `K = 1500`): fabrication is strictly worse than honesty
exactly for true costs below `400 = 3 * 125 + 0.25 * 100`. -/
theorem runtime_breakeven_max_cost (c : Nat) :
    fabPayoff auditProbabilityBps baseRewardPerCommitment 1500
        < honestPayoff baseRewardPerCommitment c ↔ c < 400 := by
  unfold fabPayoff
  rw [fab_lt_honest_iff _ _ _ _ _ _ (by decide)]
  simp only [auditProbabilityBps, baseRewardPerCommitment]
  omega

/-- Runtime break-even, collateral only, for every declared cost up to 75
(including unpriced tasks, `K = 900`): the threshold is a true cost of
`250 = 3 * 75 + 25`. -/
theorem runtime_breakeven_reward_floor (c : Nat) :
    fabPayoff auditProbabilityBps baseRewardPerCommitment 900
        < honestPayoff baseRewardPerCommitment c ↔ c < 250 := by
  unfold fabPayoff
  rw [fab_lt_honest_iff _ _ _ _ _ _ (by decide)]
  simp only [auditProbabilityBps, baseRewardPerCommitment]
  omega

/-! ### Sensitivity to false audit failures

The only place an honest FAIL is modelled. `e` is the probability, in bps,
that an honest commitment is selected AND wrongly failed. -/

/-- Honest expected payoff times `10_000` when an honest commitment is
wrongly failed with probability `e` bps, losing the reward, the collateral
`K` and a bond slash `S`. -/
def honestPayoffFP (e R c K S : Nat) : Int :=
  10000 * ((R : Int) - (c : Int)) - ((e * (R + K + S) : Nat) : Int)

theorem honestPayoffFP_negative_iff (e R c K S : Nat) :
    honestPayoffFP e R c K S < 0 ↔ 10000 * R < 10000 * c + e * (R + K + S) := by
  unfold honestPayoffFP
  omega

/-- Collateral amplifies false-positive risk. At runtime constants with
`K = 1500`, a first-offence bond slash of 1500 and a true cost of half the
reward, honest work has negative expectation as soon as the unconditional
false-FAIL rate exceeds 161 bps (about 6.5% of audited commitments). -/
theorem runtime_false_fail_tolerance (e : Nat) :
    honestPayoffFP e baseRewardPerCommitment 50 1500 firstOffenceSlash < 0 ↔ 161 < e := by
  rw [honestPayoffFP_negative_iff, firstOffenceSlash_eq]
  simp only [baseRewardPerCommitment]
  omega

/-! ## 3. N concurrent commitments

A *world* is a weight together with an audit outcome for every commitment
index. A list of worlds is an arbitrary finite joint distribution over audit
outcomes: draws may be correlated in any way (for example all commitments of
one epoch selected together). The only hypothesis on it is the marginal one:
each commitment is selected with probability exactly `P` bps. No independence
is assumed anywhere; `linearity_of_expectation` is proved, not postulated. -/

/-- One outstanding commitment: reward `R`, true cost `c`, the task's
declared cost `C`, and the collateral `K` it locked. -/
structure Commitment where
  R : Nat
  c : Nat
  C : Nat
  K : Nat

/-- A weighted joint audit outcome: `a i = true` iff commitment `i` is
selected (and, if fabricated, caught). -/
abbrev World := Nat × (Nat → Bool)

def totalWeight : List World → Nat
  | [] => 0
  | (w, _) :: rest => w + totalWeight rest

/-- Total weight of the worlds in which commitment `i` is audited. -/
def auditWeight (i : Nat) : List World → Nat
  | [] => 0
  | (w, a) :: rest => (if a i then w else 0) + auditWeight i rest

/-- Unnormalised expectation: sum of `weight * f outcome`. -/
def expect (f : (Nat → Bool) → Int) : List World → Int
  | [] => 0
  | (w, a) :: rest => (w : Int) * f a + expect f rest

/-- Realised payoff of one commitment (unscaled): honest gets `R - c`;
fabricated gets `-K` if audited and `R` otherwise. Collateral only. -/
def realized (x : Commitment) (fab audited : Bool) : Int :=
  if fab then (if audited then -(x.K : Int) else (x.R : Int)) else (x.R : Int) - (x.c : Int)

/-- Realised total over all commitments; `σ i = true` means commitment `i`
(counting from the offset) is fabricated. -/
def realizedTotal (σ a : Nat → Bool) : Nat → List Commitment → Int
  | _, [] => 0
  | i, x :: xs => realized x (σ i) (a i) + realizedTotal σ a (i + 1) xs

/-- Sum of per-commitment expected payoffs (times `10_000`). -/
def expectedTotal (P : Nat) (σ : Nat → Bool) : Nat → List Commitment → Int
  | _, [] => 0
  | i, x :: xs =>
    (if σ i then fabPayoff P x.R x.K else honestPayoff x.R x.c) + expectedTotal P σ (i + 1) xs

/-- The strategy that fabricates nothing. -/
def allHonest : Nat → Bool := fun _ => false

theorem expect_zero (Ω : List World) : expect (fun _ => 0) Ω = 0 := by
  induction Ω with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨w, a⟩ := hd
    simp only [expect, ih]
    omega

theorem expect_add (f g : (Nat → Bool) → Int) (Ω : List World) :
    expect (fun a => f a + g a) Ω = expect f Ω + expect g Ω := by
  induction Ω with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨w, a⟩ := hd
    simp only [expect, ih, Int.mul_add]
    omega

theorem expect_mono (f g : (Nat → Bool) → Int) (h : ∀ a, f a ≤ g a) (Ω : List World) :
    expect f Ω ≤ expect g Ω := by
  induction Ω with
  | nil => exact Int.le_refl _
  | cons hd tl ih =>
    obtain ⟨w, a⟩ := hd
    have := Int.mul_le_mul_of_nonneg_left (h a) (Int.natCast_nonneg w)
    simp only [expect]
    omega

theorem expect_const (k : Int) (Ω : List World) :
    expect (fun _ => k) Ω = (totalWeight Ω : Int) * k := by
  induction Ω with
  | nil => simp [expect, totalWeight]
  | cons hd tl ih =>
    obtain ⟨w, a⟩ := hd
    simp only [expect, totalWeight, ih, Int.natCast_add, Int.add_mul]

theorem expect_honest (x : Commitment) (i : Nat) (Ω : List World) :
    expect (fun a => realized x false (a i)) Ω
      = (totalWeight Ω : Int) * ((x.R : Int) - (x.c : Int)) :=
  expect_const ((x.R : Int) - (x.c : Int)) Ω

theorem expect_fab (x : Commitment) (i : Nat) (Ω : List World) :
    expect (fun a => realized x true (a i)) Ω
      = ((totalWeight Ω : Int) - (auditWeight i Ω : Int)) * (x.R : Int)
        - (auditWeight i Ω : Int) * (x.K : Int) := by
  induction Ω with
  | nil => simp [expect, totalWeight, auditWeight]
  | cons hd tl ih =>
    obtain ⟨w, a⟩ := hd
    simp only [expect, totalWeight, auditWeight, ih]
    cases a i <;> simp only [realized, ↓reduceIte, Int.natCast_add] <;> grind

theorem fabPayoff_eq (P R K : Nat) (hP : P ≤ 10000) :
    fabPayoff P R K = (10000 - (P : Int)) * (R : Int) - (P : Int) * (K : Int) := by
  unfold fabPayoff fabPayoffGen
  have e1 : (((10000 - P - 0) * R : Nat) : Int) = (10000 - (P : Int)) * (R : Int) := by
    rw [Nat.sub_zero, Int.natCast_mul, Int.natCast_sub hP]
    rfl
  have e2 : ((P * (K + 0) : Nat) : Int) = (P : Int) * (K : Int) := by
    rw [Nat.add_zero, Int.natCast_mul]
  rw [e1, e2]

/-- Expected payoff of a single commitment under an arbitrary joint
distribution depends only on its own marginal audit probability. -/
theorem expect_single (P : Nat) (hP : P ≤ 10000) (Ω : List World) (i : Nat)
    (hmarg : 10000 * auditWeight i Ω = P * totalWeight Ω) (x : Commitment) (fab : Bool) :
    10000 * expect (fun a => realized x fab (a i)) Ω
      = (totalWeight Ω : Int) * (if fab then fabPayoff P x.R x.K else honestPayoff x.R x.c) := by
  have hmargI : 10000 * (auditWeight i Ω : Int) = (P : Int) * (totalWeight Ω : Int) := by
    have := congrArg (fun n : Nat => (n : Int)) hmarg
    simpa [Int.natCast_mul] using this
  cases fab with
  | false =>
    rw [expect_honest]
    simp only [honestPayoff]
    grind
  | true =>
    rw [expect_fab, fabPayoff_eq P x.R x.K hP]
    simp only [↓reduceIte]
    grind

/-- **Linearity of expectation, machine-checked.** For ANY finite joint
distribution over audit outcomes whose marginals are `P` (no independence
between commitments), the expected total payoff of any strategy equals the
sum of the per-commitment expected payoffs. -/
theorem linearity_of_expectation (P : Nat) (hP : P ≤ 10000) (Ω : List World)
    (hmarg : ∀ i, 10000 * auditWeight i Ω = P * totalWeight Ω)
    (σ : Nat → Bool) (xs : List Commitment) (i : Nat) :
    10000 * expect (fun a => realizedTotal σ a i xs) Ω
      = (totalWeight Ω : Int) * expectedTotal P σ i xs := by
  induction xs generalizing i with
  | nil => simp [realizedTotal, expectedTotal, expect_zero]
  | cons x xs ih =>
    simp only [realizedTotal, expectedTotal]
    rw [expect_add (fun a => realized x (σ i) (a i)) (fun a => realizedTotal σ a (i + 1) xs),
      Int.mul_add, ih (i + 1), expect_single P hP Ω i (hmarg i) x (σ i), Int.mul_add]

theorem expectedTotal_le_allHonest (P : Nat) (σ : Nat → Bool) (xs : List Commitment)
    (h : ∀ x ∈ xs, fabPayoff P x.R x.K ≤ honestPayoff x.R x.c) (i : Nat) :
    expectedTotal P σ i xs ≤ expectedTotal P allHonest i xs := by
  induction xs generalizing i with
  | nil => exact Int.le_refl _
  | cons x xs ih =>
    have hx := h x (List.mem_cons_self ..)
    have ih' := ih (fun y hy => h y (List.mem_cons_of_mem _ hy)) (i + 1)
    show (if σ i then fabPayoff P x.R x.K else honestPayoff x.R x.c)
        + expectedTotal P σ (i + 1) xs
      ≤ honestPayoff x.R x.c + expectedTotal P allHonest (i + 1) xs
    split <;> omega

theorem expectedTotal_lt_allHonest (P : Nat) (σ : Nat → Bool) (xs : List Commitment)
    (h : ∀ x ∈ xs, fabPayoff P x.R x.K < honestPayoff x.R x.c) (i : Nat)
    (hex : ∃ j, j < xs.length ∧ σ (i + j) = true) :
    expectedTotal P σ i xs < expectedTotal P allHonest i xs := by
  induction xs generalizing i with
  | nil =>
    obtain ⟨j, hj, _⟩ := hex
    simp at hj
  | cons x xs ih =>
    have hx := h x (List.mem_cons_self ..)
    have htl : ∀ y ∈ xs, fabPayoff P y.R y.K < honestPayoff y.R y.c :=
      fun y hy => h y (List.mem_cons_of_mem _ hy)
    show (if σ i then fabPayoff P x.R x.K else honestPayoff x.R x.c)
        + expectedTotal P σ (i + 1) xs
      < honestPayoff x.R x.c + expectedTotal P allHonest (i + 1) xs
    by_cases hσ : σ i = true
    · have hle := expectedTotal_le_allHonest P σ xs (fun y hy => Int.le_of_lt (htl y hy)) (i + 1)
      rw [ite_eq_left_of_eq_true _ _ (eq_true hσ)]
      omega
    · obtain ⟨j, hj, hσj⟩ := hex
      cases j with
      | zero => exact absurd hσj hσ
      | succ j' =>
        have hlt := ih htl (i + 1)
          ⟨j', by simpa using hj, by rw [show i + 1 + j' = i + (j' + 1) by omega]; exact hσj⟩
        rw [ite_eq_right_of_eq_false _ _ (eq_false hσ)]
        omega

/-- Per-commitment condition under which collateral deters: sufficient
collateral for the task's declared cost, a true cost within the declared
cost, and a positive reward. -/
def WellCollateralised (P m : Nat) (x : Commitment) : Prop :=
  Sufficient P m x.R x.C x.K ∧ x.c ≤ x.C ∧ 0 < x.R

/-- **Headline 3 (N-independence).** For any number of concurrent
commitments, any subset fabricated (`σ`), and any joint distribution of audit
draws with marginal `P` for each commitment (NO independence assumption: the
draws may be perfectly correlated), the expected total payoff is at most that
of fabricating none. The bond slash is an arbitrary non-negative function of
the realised audit outcome, so the conclusion does not depend on the slash
schedule, on same-epoch merging, or on how much bond is left: collateral
alone carries the result.

Assumes each commitment is `WellCollateralised` with `margin >= 100`, a
selected fabrication is always caught, honest commitments always pass. -/
theorem honest_maximizes_total (P m : Nat) (hP0 : 0 < P) (hP : P ≤ 10000) (hm : 100 ≤ m)
    (Ω : List World) (hmarg : ∀ i, 10000 * auditWeight i Ω = P * totalWeight Ω)
    (σ : Nat → Bool) (xs : List Commitment) (hxs : ∀ x ∈ xs, WellCollateralised P m x)
    (slash : (Nat → Bool) → Nat) :
    expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω
      ≤ expect (fun a => realizedTotal allHonest a 0 xs) Ω := by
  have h1 : expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω
      ≤ expect (fun a => realizedTotal σ a 0 xs) Ω :=
    expect_mono _ _ (fun a => by omega) Ω
  have h2 := linearity_of_expectation P hP Ω hmarg σ xs 0
  have h3 := linearity_of_expectation P hP Ω hmarg allHonest xs 0
  have h4 := expectedTotal_le_allHonest P σ xs
    (fun x hx => Int.le_of_lt
      (fabrication_strictly_worse P m x.R x.C x.K x.c 0 hP0 hP (hxs x hx).2.2 hm
        (hxs x hx).2.1 (hxs x hx).1)) 0
  have h5 := Int.mul_le_mul_of_nonneg_left h4 (Int.natCast_nonneg (totalWeight Ω))
  omega

/-- Strict version: fabricating at least one commitment is strictly worse
than fabricating none, for any joint audit distribution of positive weight. -/
theorem any_fabrication_strictly_loses (P m : Nat) (hP0 : 0 < P) (hP : P ≤ 10000)
    (hm : 100 ≤ m) (Ω : List World) (hW : 0 < totalWeight Ω)
    (hmarg : ∀ i, 10000 * auditWeight i Ω = P * totalWeight Ω)
    (σ : Nat → Bool) (xs : List Commitment) (hxs : ∀ x ∈ xs, WellCollateralised P m x)
    (hex : ∃ j, j < xs.length ∧ σ j = true) (slash : (Nat → Bool) → Nat) :
    expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω
      < expect (fun a => realizedTotal allHonest a 0 xs) Ω := by
  have h1 : expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω
      ≤ expect (fun a => realizedTotal σ a 0 xs) Ω :=
    expect_mono _ _ (fun a => by omega) Ω
  have h2 := linearity_of_expectation P hP Ω hmarg σ xs 0
  have h3 := linearity_of_expectation P hP Ω hmarg allHonest xs 0
  have h4 := expectedTotal_lt_allHonest P σ xs
    (fun x hx =>
      fabrication_strictly_worse P m x.R x.C x.K x.c 0 hP0 hP (hxs x hx).2.2 hm
        (hxs x hx).2.1 (hxs x hx).1) 0
    (by obtain ⟨j, hj, hσ⟩ := hex; exact ⟨j, hj, by rw [Nat.zero_add]; exact hσ⟩)
  have hWI : (0 : Int) < (totalWeight Ω : Int) := by omega
  have h5 := Int.mul_lt_mul_of_pos_left h4 hWI
  omega

/-- A perfectly correlated joint distribution: with weight 1 every
commitment is audited at once, with weight 3 none is. Each marginal is 25%. -/
def correlatedWorlds : List World := [(1, fun _ => true), (3, fun _ => false)]

theorem correlatedWorlds_marginal (i : Nat) :
    10000 * auditWeight i correlatedWorlds = auditProbabilityBps * totalWeight correlatedWorlds := by
  rfl

/-- Three concurrent runtime commitments at the largest admissible cost. -/
def runtimeCommitments : List Commitment :=
  [⟨100, 125, 125, 1500⟩, ⟨100, 60, 125, 1500⟩, ⟨100, 0, 0, 900⟩]

theorem runtimeCommitments_wellCollateralised :
    ∀ x ∈ runtimeCommitments, WellCollateralised auditProbabilityBps marginX100 x := by
  intro x hx
  simp only [runtimeCommitments, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl <;>
    exact ⟨by unfold Sufficient required; decide, by decide, by decide⟩

/-- Linearity at runtime constants under perfectly correlated audits, with
the first and third commitments fabricated. -/
example :
    10000 * expect (fun a => realizedTotal (fun i => i != 1) a 0 runtimeCommitments)
        correlatedWorlds
      = (totalWeight correlatedWorlds : Int)
        * expectedTotal auditProbabilityBps (fun i => i != 1) 0 runtimeCommitments :=
  linearity_of_expectation auditProbabilityBps (by decide) correlatedWorlds
    correlatedWorlds_marginal _ runtimeCommitments 0

/-- Instantiation at runtime constants with perfectly correlated audits and
every commitment fabricated: the hypotheses are satisfiable and the strict
conclusion holds, whatever the bond slash. -/
example (slash : (Nat → Bool) → Nat) :
    expect (fun a => realizedTotal (fun _ => true) a 0 runtimeCommitments - (slash a : Int))
        correlatedWorlds
      < expect (fun a => realizedTotal allHonest a 0 runtimeCommitments) correlatedWorlds :=
  any_fabrication_strictly_loses auditProbabilityBps marginX100 (by decide) (by decide)
    (by decide) correlatedWorlds (by decide) correlatedWorlds_marginal (fun _ => true)
    runtimeCommitments runtimeCommitments_wellCollateralised ⟨0, by decide, rfl⟩ slash

example (slash : (Nat → Bool) → Nat) :
    expect (fun a => realizedTotal (fun i => i == 1) a 0 runtimeCommitments - (slash a : Int))
        correlatedWorlds
      ≤ expect (fun a => realizedTotal allHonest a 0 runtimeCommitments) correlatedWorlds :=
  honest_maximizes_total auditProbabilityBps marginX100 (by decide) (by decide) (by decide)
    correlatedWorlds correlatedWorlds_marginal _ runtimeCommitments
    runtimeCommitments_wellCollateralised slash

/-! ## 4. Break theorems

Each is a machine-checked statement that a desired property FAILS. Unless a
name says `collateralOnly`, the bond loss `S` is included and set to
`wholeMinBond` (the entire minimum bond, more than any coded slash), so the
break survives every bond slash a minimum-bond worker can suffer. -/

/-! ### (i) Under-declared cost -/

/-- **Break (i), general.** No collateral and no bond loss, however large,
deters fabrication against an arbitrary true cost: for every `P`, `R`, `K`,
`S` and declared `C` there is a true cost above `C` at which fabrication
strictly beats honest work. The chain sees only the declared `C`
(`task.expected_round_cost`, creator-supplied, never measured). -/
theorem break_underdeclared_cost (P R K S C : Nat) (hP : P ≤ 10000) :
    ∃ c, C < c ∧ honestPayoff R c < fabPayoffGen P 0 R K S := by
  refine ⟨C + P * (K + S) + P * R + 1, by omega, ?_⟩
  rw [honest_lt_fab_iff P 0 R K S _ (by omega), Nat.add_zero]
  omega

example : ∃ c, 125 < c ∧ honestPayoff baseRewardPerCommitment c
    < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 wholeMinBond :=
  break_underdeclared_cost auditProbabilityBps baseRewardPerCommitment 1500 wholeMinBond 125
    (by decide)

/-- **Break (i), runtime instance.** A task declaring the largest admissible
cost `C = 125` is admitted and gets `K = 1500`; if its true cost is `4151`,
fabrication strictly beats honest work even when a caught fabricator loses
the collateral AND the entire minimum bond of 15_000. -/
theorem break_underdeclared_cost_runtime :
    ensureEconomicallyDeterred false minWorkerBond auditProbabilityBps auditFailureSlashBps
        marginX100 baseRewardPerCommitment 125 = .ok ∧
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 125
        = some 1500 ∧
    honestPayoff baseRewardPerCommitment 4151
      < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 wholeMinBond := by
  decide

/-- Exact runtime thresholds for break (i) at declared `C = 125`,
`K = 1500`: fabrication strictly beats honesty iff the true cost exceeds
`4150` (whole minimum bond lost), `775` (first-offence slash of 1500), or
`400` (collateral only). -/
theorem break_underdeclared_cost_thresholds (c : Nat) :
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 wholeMinBond
      ↔ 4150 < c) ∧
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 firstOffenceSlash
      ↔ 775 < c) ∧
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0
      ↔ 400 < c) := by
  refine ⟨?_, ?_, ?_⟩
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide)]
    simp only [auditProbabilityBps, baseRewardPerCommitment, wholeMinBond, minWorkerBond]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide), firstOffenceSlash_eq]
    simp only [auditProbabilityBps, baseRewardPerCommitment]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide)]
    simp only [auditProbabilityBps, baseRewardPerCommitment]
    omega

/-- The 7B reference workload of docs/TOKENOMICS.md section 3 costs 1000
bond units per round and cannot be declared truthfully (`C = 1000` is
rejected). Declared at the admissible maximum `C = 125` instead, fabrication
strictly beats honest work on a first offence (collateral 1500 plus bond
slash 1500). -/
theorem break_reference_workload_underdeclared :
    ensureEconomicallyDeterred false minWorkerBond auditProbabilityBps auditFailureSlashBps
        marginX100 baseRewardPerCommitment 1000 = .insufficientBond ∧
    honestPayoff baseRewardPerCommitment 1000
      < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 firstOffenceSlash := by
  decide

/-- Scope of break (i): it makes fabrication better than HONEST work, never
better than abstaining. In every instance above the honest payoff is itself
negative (`c > R`). So break (i) bites only for a worker who must or wants to
participate anyway (an abstention penalty, reputation, an outside interest in
the task); such forces are outside this model. -/
theorem break_underdeclared_cost_scope (c : Nat) (hc : 400 < c) :
    honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0 ∧
    fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0 < 0 ∧
    honestPayoff baseRewardPerCommitment c < 0 := by
  refine ⟨(break_underdeclared_cost_thresholds c).2.2.mpr hc, by decide, ?_⟩
  rw [honest_negative_iff]
  simp only [baseRewardPerCommitment]
  omega

/-- If abstaining itself costs `A` (for example an inactivity sanction),
fabrication beats abstaining exactly when the expected loss is below the
expected reward plus that penalty. Stated as an equivalence because whether
any such `A` applies to a non-submitting worker was not established here. -/
theorem fab_beats_penalised_abstention_iff (P R K S A : Nat) :
    -(10000 * (A : Int)) < fabPayoffGen P 0 R K S ↔
      P * (K + S) < (10000 - P) * R + 10000 * A := by
  unfold fabPayoffGen
  have : 10000 - P - 0 = 10000 - P := Nat.sub_zero _
  rw [this]
  omega

/-! ### (ii) Zero or reduced detection -/

/-- **Break (ii).** If a fabricated commitment is never caught (`d = 0`,
`w = 0`), fabrication strictly beats honest work for every positive true
cost, whatever the collateral `K` and bond loss `S`. Collateral deters only
through the probability of being caught. -/
theorem break_zero_detection (R K S c : Nat) (hc : 0 < c) :
    honestPayoff R c < fabPayoffGen 0 0 R K S := by
  rw [honest_lt_fab_iff 0 0 R K S c (by decide)]
  omega

example : honestPayoff baseRewardPerCommitment 1
    < fabPayoffGen 0 0 baseRewardPerCommitment 1500 wholeMinBond :=
  break_zero_detection _ _ _ _ (by decide)

/-- The chain itself fails closed when its configured `P` is zero: no
priced task with a positive margin is admitted. -/
theorem priced_task_rejected_at_zero_probability (a : Bool) (B f m R C : Nat)
    (hC : 0 < C) (hm : 0 < m) :
    ensureEconomicallyDeterred a B 0 f m R C ≠ .ok := by
  intro h
  obtain ⟨_, _, _, hle⟩ := (ensureEconomicallyDeterred_ok_iff a B 0 f m R C hC).mp h
  have hreq : 0 < required 0 m R C := by
    unfold required
    exact Nat.mul_pos hm (by omega)
  unfold BondInequality at hle
  rw [Nat.mul_zero, Nat.zero_mul, Nat.zero_mul] at hle
  omega

/-- **Break (ii), partial detection at runtime constants.** The collateral
is sized for a caught probability equal to the selection probability (2500
bps). With truthful cost `C = c = 125` and `K = 1500`, fabrication strictly
beats honest work (which itself loses 25 here, since `c > R`; see
`break_partial_detection_profitable_runtime` for the unconfounded form) as
soon as the true caught probability `d` falls to 75 bps
or below when the whole minimum bond is also lost (3% of selected audits), to
403 bps or below with a first-offence slash (16.1%), and to 781 bps or below
on collateral alone (31.2%). This is the
reachable form of break (ii): within-epsilon drift, partial cheating, a
colluding committee, or the task-registry mirror `AuditProbabilityBps`
drifting above the live `FlPow::AuditProbability`. -/
theorem break_partial_detection_runtime (d : Nat) (hd : d ≤ 10000) :
    (honestPayoff baseRewardPerCommitment 125
        < fabPayoffGen d 0 baseRewardPerCommitment 1500 wholeMinBond ↔ d ≤ 75) ∧
    (honestPayoff baseRewardPerCommitment 125
        < fabPayoffGen d 0 baseRewardPerCommitment 1500 firstOffenceSlash ↔ d ≤ 403) ∧
    (honestPayoff baseRewardPerCommitment 125
        < fabPayoffGen d 0 baseRewardPerCommitment 1500 0 ↔ d ≤ 781) := by
  refine ⟨?_, ?_, ?_⟩
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by omega)]
    simp only [baseRewardPerCommitment, wholeMinBond, minWorkerBond]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by omega), firstOffenceSlash_eq]
    simp only [baseRewardPerCommitment]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by omega)]
    simp only [baseRewardPerCommitment]
    omega

/-- **Break (ii), outright profit.** The previous theorem compares against
honest work at `c = 125 > R`, which already loses money. This one does not:
at runtime constants with `K = 1500`, fabrication has strictly POSITIVE
expected payoff, whatever the true cost, as soon as the caught probability
is at most 60 bps (whole minimum bond also lost; 2.4% of selected audits),
322 bps (first-offence slash; 12.9%) or 624 bps (collateral only; 25%).
For `K = 900` (declared cost up to 75, and unpriced tasks) the thresholds
are 62, 399 and 999 bps. Unlike breaks (i) and (iii), this one beats
abstaining, so it is a self-financing attack wherever such a detection rate
is achievable. Whether it is achievable is outside this slice. -/
theorem break_partial_detection_profitable_runtime (d : Nat) (hd : d ≤ 10000) :
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 1500 wholeMinBond ↔ d ≤ 60) ∧
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 1500 firstOffenceSlash ↔ d ≤ 322) ∧
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 1500 0 ↔ d ≤ 624) ∧
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 900 wholeMinBond ↔ d ≤ 62) ∧
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 900 firstOffenceSlash ↔ d ≤ 399) ∧
    (0 < fabPayoffGen d 0 baseRewardPerCommitment 900 0 ↔ d ≤ 999) := by
  simp only [fab_pos_iff, firstOffenceSlash_eq, baseRewardPerCommitment, wholeMinBond,
    minWorkerBond]
  omega

/-- Zero detection is profitable outright for any positive reward. -/
theorem break_zero_detection_profitable (R K S : Nat) (hR : 0 < R) :
    0 < fabPayoffGen 0 0 R K S := by
  rw [fab_pos_iff]
  omega

/-- Outright-profit form of the release-path conditional below: with
`d + w = 2500`, `K = 1500`, collateral only, fabrication has positive
expectation iff at most 499 of the 2500 bps of selected audits end in a
caught verdict (more than 80% released without penalty). -/
theorem break_release_path_profitable_collateralOnly (d : Nat) (hd : d ≤ 2500) :
    0 < fabPayoffGen d (2500 - d) baseRewardPerCommitment 1500 0 ↔ d ≤ 499 := by
  simp only [fab_pos_iff, baseRewardPerCommitment]
  omega

/-- Conditional break: if a selected fabrication is released without penalty
(contribution withheld, collateral returned) often enough, fabrication beats
honest work at a truthful cost. At runtime constants, `C = c = 125`,
`K = 1500`, with `d + w = 2500` (selected), collateral only: profitable iff
the caught share `d` is at most 666 bps, i.e. more than about 73% of selected
audits end in a no-penalty release. Whether a worker can cause that is NOT
established here; this only prices it. -/
theorem break_release_path_collateralOnly (d : Nat) (hd : d ≤ 2500) :
    honestPayoff baseRewardPerCommitment 125
        < fabPayoffGen d (2500 - d) baseRewardPerCommitment 1500 0 ↔ d ≤ 666 := by
  rw [honest_lt_fab_iff _ _ _ _ _ _ (by omega)]
  simp only [baseRewardPerCommitment]
  omega

/-! ### (iii) The unpriced-task bypass -/

/-- **Break (iii).** The bypass exists and is total: with the genesis flag
`allowUnpricedTasks = true`, a task declaring `expected_round_cost = 0` is
admitted for EVERY bond, audit probability, slash and margin, including all
of them zero. The early return at `task-registry/src/lib.rs:2180-2186` skips
the whole inequality, not just its cost term, and skips the
`probability <= 10_000` sanity check as well. -/
theorem break_unpriced_bypass (B P f m R : Nat) :
    ensureEconomicallyDeterred true B P f m R 0 = .ok := by
  simp [ensureEconomicallyDeterred]

example : ensureEconomicallyDeterred true 0 0 0 0 baseRewardPerCommitment 0 = .ok :=
  break_unpriced_bypass _ _ _ _ _

/-- With the runtime default (`AllowUnpricedTasks = false`,
`runtime/src/lib.rs:609`) the same task is rejected with
`RoundCostRequired`. Development and local chain specs set the flag to `true`
(`chain/node/src/chain_spec.rs:257`, `:317`); the production patch sets
`false` (`:915`) and `scripts/check_prod_spec.py:927` enforces it. -/
theorem unpriced_rejected_by_default (B P f m R : Nat) :
    ensureEconomicallyDeterred false B P f m R 0 = .roundCostRequired := by
  simp [ensureEconomicallyDeterred]

/-- The collateral is NOT bypassed: `commitment_collateral` has no branch on
`C = 0`, so an unpriced task still locks the reward-term collateral, the
least `K` with `P * 100 * K >= m * R * (10_000 - P)`. -/
theorem unpriced_collateral_is_reward_term (P m R K : Nat)
    (h : commitmentCollateral P m R 0 = some K) :
    m * (R * (10000 - P)) ≤ P * 100 * K ∧
      ∀ K', m * (R * (10000 - P)) ≤ P * 100 * K' → K ≤ K' := by
  have hreq : required P m R 0 = m * (R * (10000 - P)) := by
    unfold required
    rw [Nat.zero_mul, Nat.max_eq_right (Nat.zero_le _)]
  have := commitmentCollateral_isLeast P m R 0 K h
  unfold Sufficient at this
  rw [hreq] at this
  exact this

/-- **Break (iii), consequence at runtime constants.** On an unpriced task
`K = 900` prices only the unearned reward, not the saved compute. Fabrication
strictly beats honest work iff the true round cost exceeds `4000` (whole
minimum bond lost), `625` (first-offence slash) or `250` (collateral only).
It still never beats abstaining (`fabrication_never_beats_abstaining`). -/
theorem break_unpriced_task_runtime (c : Nat) :
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 0 = some 900 ∧
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 900 wholeMinBond
      ↔ 4000 < c) ∧
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 900 firstOffenceSlash
      ↔ 625 < c) ∧
    (honestPayoff baseRewardPerCommitment c
        < fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 900 0
      ↔ 250 < c) := by
  refine ⟨runtime_collateral_unpriced, ?_, ?_, ?_⟩
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide)]
    simp only [auditProbabilityBps, baseRewardPerCommitment, wholeMinBond, minWorkerBond]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide), firstOffenceSlash_eq]
    simp only [auditProbabilityBps, baseRewardPerCommitment]
    omega
  · rw [honest_lt_fab_iff _ _ _ _ _ _ (by decide)]
    simp only [auditProbabilityBps, baseRewardPerCommitment]
    omega

/-! ### (iv) Other findings in this slice -/

/-- **(iv-a) Latent hazard, not an exploit.** The last line of
`commitment_collateral` is `amount.saturated_into()`, which clamps instead of
failing closed. For any balance type too narrow to hold the computed `K`, the
value actually reserved is NOT sufficient. Reachability: never at the runtime
configuration (`Balance = u128`, `commitmentCollateralBalance_u128`); never
for an admitted priced task at any width that holds the bond
(`saturation_unreachable_for_admitted_priced_task`). The only remaining route
is an unpriced task on a chain whose balance type is narrower than `u128`
while `MaxRewardPerCommitment` (a `Get<u128>`, `task-registry/src/lib.rs:323`)
is large enough that the reward-term collateral does not fit. -/
theorem latent_saturating_conversion (bits P m R C K : Nat)
    (h : commitmentCollateral P m R C = some K) (hsat : 2 ^ bits - 1 < K) :
    commitmentCollateralBalance bits P m R C = some (2 ^ bits - 1) ∧
      ¬ Sufficient P m R C (2 ^ bits - 1) := by
  constructor
  · unfold commitmentCollateralBalance saturatedInto
    rw [h]
    simp only [Option.map_some]
    congr 1
    omega
  · intro hs
    have := (commitmentCollateral_isLeast P m R C K h).2 _ hs
    omega

/-- Arithmetic illustration for a 64-bit balance: a declared cost of `2^64`
needs `K = 12 * 2^64`, which is clamped to `2^64 - 1`, under one twelfth of
the required collateral, and the call still returns `Some`. This is NOT an
admitted task (no 64-bit bond satisfies the bond inequality for that cost);
it only shows the clamp is fail-open when reached. -/
theorem latent_saturating_conversion_u64 :
    commitmentCollateralBalance 64 2500 300 100 (2 ^ 64) = some (2 ^ 64 - 1) ∧
      ¬ Sufficient 2500 300 100 (2 ^ 64) (2 ^ 64 - 1) :=
  latent_saturating_conversion 64 2500 300 100 (2 ^ 64) (12 * 2 ^ 64) (by decide) (by decide)

/-- **Break (iv-b): honest work is individually irrational on admissible
tasks.** The admission rule accepts declared costs up to 125 while the reward
is capped at 100. On a truthfully declared task with `100 < c <= 125` honest
work has strictly negative expected payoff, fabrication is worse still, and
the unique best response is to abstain: the task is admitted but no rational
worker serves it honestly. (The comment at `runtime/src/lib.rs:591-593`
describes the raised bound as letting the declared cost "cover" the reward;
the admission rule has no upper link between `C` and `R`.) -/
theorem break_admitted_task_not_individually_rational (c : Nat) (h1 : 100 < c) (h2 : c ≤ 125) :
    ensureEconomicallyDeterred false minWorkerBond auditProbabilityBps auditFailureSlashBps
        marginX100 baseRewardPerCommitment 125 = .ok ∧
    honestPayoff baseRewardPerCommitment c < 0 ∧
    fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 1500 0
      < honestPayoff baseRewardPerCommitment c := by
  refine ⟨by decide, ?_, ?_⟩
  · rw [honest_negative_iff]
    simp only [baseRewardPerCommitment]
    omega
  · exact (runtime_breakeven_max_cost c).mpr (by omega)

/-! ## 5. The bond inequality as coded -/

/-- If the bond inequality holds and a caught fabricator loses exactly
`S = f * B / 10_000` of bond (and no collateral), fabrication is strictly
worse than honesty for a single commitment at truthful cost. This is the
pre-collateral, single-commitment, first-offence reading of S8. -/
theorem bond_inequality_deters_single_commitment (B P f m R C c S : Nat)
    (hP0 : 0 < P) (hP : P ≤ 10000) (hR : 0 < R) (hm : 100 ≤ m) (hc : c ≤ C)
    (hS : 10000 * S = f * B) (h : BondInequality B P f m R C) :
    fabPayoffGen P 0 R 0 S < honestPayoff R c := by
  have hsuff : Sufficient P m R C S := by
    unfold BondInequality at h
    unfold Sufficient
    have e : B * P * f * 100 = P * 100 * S * 10000 := by
      calc B * P * f * 100 = P * 100 * (f * B) := by
            rw [Nat.mul_comm B P, Nat.mul_assoc P B f, Nat.mul_comm B f, Nat.mul_assoc P (f * B) 100,
              Nat.mul_comm (f * B) 100, ← Nat.mul_assoc]
        _ = P * 100 * (10000 * S) := by rw [hS]
        _ = P * 100 * S * 10000 := by rw [Nat.mul_comm 10000 S, ← Nat.mul_assoc]
    rw [e] at h
    exact Nat.le_of_mul_le_mul_right h (by decide)
  have := fabrication_strictly_worse P m R C S c 0 hP0 hP hR hm hc hsuff
  rw [fab_lt_honest_iff P 0 R S 0 c (by omega)] at this
  rw [fab_lt_honest_iff P 0 R 0 S c (by omega)]
  rw [Nat.add_zero] at this
  rw [Nat.zero_add]
  exact this

/-- **Headline 5a.** The bond inequality holds at runtime constants
(`B = 15_000`, `f = 1_000` bps, `P = 2_500` bps, margin 300, `R = 100`) for
the largest admissible cost `C = 125`. -/
theorem runtime_bond_inequality :
    BondInequality minWorkerBond auditProbabilityBps auditFailureSlashBps marginX100
      baseRewardPerCommitment 125 := by
  unfold BondInequality required
  decide

/-- At `C = 125` the two sides are EQUAL (`3.75e12` each). The code compares
with `>=` (`task-registry/src/lib.rs:2209`) so the task is admitted; the
rustdoc above the function (`:2164`), the field doc (`:188`) and the runtime
comment (`runtime/src/lib.rs:597`) all state the strict form
`P * f * B > lambda * C_round`, under which the largest admissible cost
would be 124. Those three comments also omit the reward term
`(1 - P) * R` that the code includes via `cost.max(reward)` (`:2202`). -/
theorem runtime_bond_inequality_is_tight :
    required auditProbabilityBps marginX100 baseRewardPerCommitment 125 * 10000
      = minWorkerBond * auditProbabilityBps * auditFailureSlashBps * 100 := by
  decide

/-- **Headline 5b.** In unbounded arithmetic the runtime bond inequality
holds exactly for declared costs up to 125. -/
theorem runtime_bond_inequality_iff (C : Nat) :
    BondInequality minWorkerBond auditProbabilityBps auditFailureSlashBps marginX100
      baseRewardPerCommitment C ↔ C ≤ 125 := by
  simp only [BondInequality, required, minWorkerBond, auditProbabilityBps,
    auditFailureSlashBps, marginX100, baseRewardPerCommitment]
  omega

/-- **Headline 5c.** The same for the function as coded, including its
`u128` overflow checks: a priced task is admitted at runtime constants iff
its declared cost is at most 125. The largest admissible `C` is 125. -/
theorem runtime_admission_iff (a : Bool) (C : Nat) (hC : 0 < C) :
    ensureEconomicallyDeterred a minWorkerBond auditProbabilityBps auditFailureSlashBps
        marginX100 baseRewardPerCommitment C = .ok ↔ C ≤ 125 := by
  rw [ensureEconomicallyDeterred_ok_iff _ _ _ _ _ _ _ hC]
  simp only [BondInequality, required, u128Max, minWorkerBond, auditProbabilityBps,
    auditFailureSlashBps, marginX100, baseRewardPerCommitment]
  omega

example : ensureEconomicallyDeterred false minWorkerBond auditProbabilityBps
    auditFailureSlashBps marginX100 baseRewardPerCommitment 125 = .ok :=
  (runtime_admission_iff false 125 (by decide)).mpr (Nat.le_refl _)

example : ensureEconomicallyDeterred false minWorkerBond auditProbabilityBps
    auditFailureSlashBps marginX100 baseRewardPerCommitment 126 = .insufficientBond := by
  decide

/-- Every priced task admitted at runtime constants gets a collateral, and it
is exactly `max(900, 12 * C)`. -/
theorem runtime_admitted_collateral (a : Bool) (C : Nat) (hC : 0 < C)
    (h : ensureEconomicallyDeterred a minWorkerBond auditProbabilityBps auditFailureSlashBps
        marginX100 baseRewardPerCommitment C = .ok) :
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment C
      = some (max 900 (12 * C)) := by
  obtain ⟨K, hK, _⟩ := admitted_task_has_collateral a _ _ _ _ _ C hC (by decide) h
  obtain ⟨_, rfl⟩ := (commitmentCollateral_eq_some_iff _ _ _ _ _).mp hK
  rw [hK]
  congr 1
  by_cases h75 : C ≤ 75
  · rw [runtime_collateral_flat_below_reward_term C h75]
    omega
  · rw [runtime_collateral_linear_above_reward_term C (by omega)]
    omega

example : fabPayoffGen auditProbabilityBps 0 baseRewardPerCommitment 0 firstOffenceSlash
    < honestPayoff baseRewardPerCommitment 125 :=
  bond_inequality_deters_single_commitment minWorkerBond auditProbabilityBps
    auditFailureSlashBps marginX100 baseRewardPerCommitment 125 125 firstOffenceSlash
    (by decide) (by decide) (by decide) (by decide) (Nat.le_refl _) (by decide)
    runtime_bond_inequality

theorem expectedTotal_replicate (P : Nat) (b : Bool) (x : Commitment) (n i : Nat) :
    expectedTotal P (fun _ => b) i (List.replicate n x)
      = (n : Int) * (if b then fabPayoff P x.R x.K else honestPayoff x.R x.c) := by
  induction n generalizing i with
  | zero => simp [expectedTotal]
  | succ n ih =>
    rw [List.replicate_succ]
    simp only [expectedTotal, ih (i + 1), Int.natCast_add, Int.add_mul]
    omega

/-- Lower bound on any strategy's expected total when the only penalty is a
bond loss capped at `B` in every outcome: the per-commitment expectations
minus `B`. Derived from `linearity_of_expectation`, for any joint audit
distribution with marginal `P`. -/
theorem capped_loss_lower_bound (P : Nat) (hP : P ≤ 10000) (Ω : List World)
    (hmarg : ∀ i, 10000 * auditWeight i Ω = P * totalWeight Ω)
    (σ : Nat → Bool) (xs : List Commitment) (B : Nat)
    (slash : (Nat → Bool) → Nat) (hslash : ∀ a, slash a ≤ B) :
    (totalWeight Ω : Int) * (expectedTotal P σ 0 xs - 10000 * (B : Int))
      ≤ 10000 * expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω := by
  have h1 : expect (fun a => realizedTotal σ a 0 xs + -(B : Int)) Ω
      ≤ expect (fun a => realizedTotal σ a 0 xs - (slash a : Int)) Ω :=
    expect_mono _ _ (fun a => by have := hslash a; omega) Ω
  rw [expect_add (fun a => realizedTotal σ a 0 xs) (fun _ => -(B : Int)),
    expect_const] at h1
  have h2 := linearity_of_expectation P hP Ω hmarg σ xs 0
  have e : (totalWeight Ω : Int) * (expectedTotal P σ 0 xs - 10000 * (B : Int))
      = (totalWeight Ω : Int) * expectedTotal P σ 0 xs
        + 10000 * ((totalWeight Ω : Int) * -(B : Int)) := by
    grind
  omega

/-- `n` concurrent commitments at runtime constants with truthful maximum
cost (`c = C = 125`) and NO per-commitment collateral (`K = 0`): the
pre-collateral, bond-only regime. -/
def bondOnlyCommitments (n : Nat) : List Commitment :=
  List.replicate n ⟨baseRewardPerCommitment, 125, 125, 0⟩

/-- **Break: the bond inequality alone is not N-independent.** Without
per-commitment collateral, for ANY joint audit distribution with marginal
25% and ANY bond-slash rule that never takes more than the minimum bond
(15_000) in total, fabricating all `n` commitments

* has strictly positive expected payoff (beats abstaining) once `n >= 201`;
* strictly beats honest work at the truthful maximum cost once `n >= 151`.

The bond inequality of this section holds throughout
(`runtime_bond_inequality`); only the per-commitment collateral of section 3
(`honest_maximizes_total`) removes this. Consistent with the 150-200 range in
ADR 0084 and `docs/evidence/2026-11-12/concurrency_ev.py`. -/
theorem break_bond_only_concurrency (Ω : List World) (hW : 0 < totalWeight Ω)
    (hmarg : ∀ i, 10000 * auditWeight i Ω = auditProbabilityBps * totalWeight Ω)
    (slash : (Nat → Bool) → Nat) (hslash : ∀ a, slash a ≤ minWorkerBond) (n : Nat) :
    (201 ≤ n →
      0 < expect (fun a => realizedTotal (fun _ => true) a 0 (bondOnlyCommitments n)
        - (slash a : Int)) Ω) ∧
    (151 ≤ n →
      expect (fun a => realizedTotal allHonest a 0 (bondOnlyCommitments n)) Ω
        < expect (fun a => realizedTotal (fun _ => true) a 0 (bondOnlyCommitments n)
          - (slash a : Int)) Ω) := by
  have hWI : (0 : Int) < (totalWeight Ω : Int) := by omega
  have hlb := capped_loss_lower_bound auditProbabilityBps (by decide) Ω hmarg (fun _ => true)
    (bondOnlyCommitments n) minWorkerBond slash hslash
  have hfab : expectedTotal auditProbabilityBps (fun _ => true) 0 (bondOnlyCommitments n)
      = (n : Int) * 750000 :=
    expectedTotal_replicate auditProbabilityBps true _ n 0
  have hhon : expectedTotal auditProbabilityBps allHonest 0 (bondOnlyCommitments n)
      = (n : Int) * (-250000) :=
    expectedTotal_replicate auditProbabilityBps false _ n 0
  have hlin := linearity_of_expectation auditProbabilityBps (by decide) Ω hmarg allHonest
    (bondOnlyCommitments n) 0
  rw [hfab] at hlb
  rw [hhon] at hlin
  have hB : ((minWorkerBond : Nat) : Int) = 15000 := rfl
  rw [hB] at hlb
  constructor
  · intro hn
    have hpos : (0 : Int) < (n : Int) * 750000 - 10000 * 15000 := by omega
    have := Int.mul_pos hWI hpos
    omega
  · intro hn
    have hlt : (n : Int) * (-250000) < (n : Int) * 750000 - 10000 * 15000 := by omega
    have := Int.mul_lt_mul_of_pos_left hlt hWI
    omega

example (slash : (Nat → Bool) → Nat) (hslash : ∀ a, slash a ≤ minWorkerBond) :
    0 < expect (fun a => realizedTotal (fun _ => true) a 0 (bondOnlyCommitments 201)
      - (slash a : Int)) correlatedWorlds :=
  (break_bond_only_concurrency correlatedWorlds (by decide) correlatedWorlds_marginal slash
    hslash 201).1 (Nat.le_refl _)

/-! ## 6. Spec 54: the credited reward is `R` or nothing

`on_verified_commitment` (`chain/pallets/rewards/src/lib.rs:2437-2544` at
`91bc0ea`) records a contribution only while rewards are active
(`:2446-2448`, the ADR 0088 kill switch) and only when the task escrow holds
the full base reward (`:2459-2477`). Otherwise the commitment earns nothing.
Spec 52 credited a draw that was short of the base. The collateral path in
`fl-pow` does not read the kill switch: a commitment still locks `K` at
submission (`fl-pow/src/lib.rs:1829-1834`) and a failed audit still forfeits
it. So the fabricator's reward `rf` of section 2 is `R` or `0`. The runtime
sets `MaxRewardPerCommitment` to `BaseRewardPerCommitment`, which is the `R`
priced by `commitment_collateral`. -/

/-- The reward credited to one commitment in spec 54: the full-base draw of
`Rewards.draw` while rewards are active, nothing while they are halted. -/
def creditedReward (rewardsActive : Bool) (R escrow : Nat) : Nat :=
  if rewardsActive then FlchainFormal.Rewards.draw R escrow else 0

theorem creditedReward_cases (a : Bool) (R escrow : Nat) :
    creditedReward a R escrow = 0 ∨ creditedReward a R escrow = R := by
  unfold creditedReward FlchainFormal.Rewards.draw
  split
  · split
    · exact Or.inr rfl
    · exact Or.inl rfl
  · exact Or.inl rfl

theorem creditedReward_le (a : Bool) (R escrow : Nat) : creditedReward a R escrow ≤ R := by
  rcases creditedReward_cases a R escrow with h | h <;> omega

/-- Section 2's deterrence result holds for the spec 54 credited reward, for
every escrow balance and in both reward modes. -/
theorem spec54_fabrication_never_beats_abstaining (P m R C K S escrow : Nat) (a : Bool)
    (hm : 100 ≤ m) (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 (creditedReward a R escrow) K S ≤ 0 :=
  fabrication_never_beats_abstaining P m R C K S _ hm (creditedReward_le a R escrow) hK

/-- Strict version, as in `fabrication_strictly_loses_money`. -/
theorem spec54_fabrication_strictly_loses_money (P m R C K S escrow : Nat) (a : Bool)
    (hP : P < 10000) (hR : 0 < R) (hm : 100 < m) (hK : Sufficient P m R C K) :
    fabPayoffGen P 0 (creditedReward a R escrow) K S < 0 :=
  fabrication_strictly_loses_money P m R C K S _ hP hR hm (creditedReward_le a R escrow) hK

/-- While rewards are halted a fabricator earns nothing and still loses the
expected forfeit `P * (K + S)`. -/
theorem halted_fabrication_payoff (P R K S escrow : Nat) :
    fabPayoffGen P 0 (creditedReward false R escrow) K S = -((P * (K + S) : Nat) : Int) := by
  simp [fabPayoffGen, creditedReward]

theorem halted_fabrication_loses (P R K S escrow : Nat) (hP : 0 < P) (hK : 0 < K) :
    fabPayoffGen P 0 (creditedReward false R escrow) K S < 0 := by
  rw [halted_fabrication_payoff]
  have : 0 < P * (K + S) := Nat.mul_pos hP (by omega)
  omega

/-- At runtime constants: the largest admissible declared cost, any escrow,
either reward mode. -/
example (a : Bool) (escrow : Nat) :
    fabPayoffGen auditProbabilityBps 0 (creditedReward a baseRewardPerCommitment escrow) 1500
      wholeMinBond ≤ 0 :=
  spec54_fabrication_never_beats_abstaining auditProbabilityBps marginX100 baseRewardPerCommitment
    125 1500 wholeMinBond escrow a (by decide)
    (commitmentCollateral_isLeast _ _ _ _ _ runtime_collateral_max_cost).1

/-! ## Axiom audit -/

#print axioms commitmentCollateral_isLeast
#print axioms commitmentCollateral_eq_some_iff
#print axioms admitted_task_has_collateral
#print axioms fab_lt_honest_iff
#print axioms fabrication_strictly_worse
#print axioms fabrication_strictly_worse_as_coded
#print axioms margin_tolerates_underdeclared_cost
#print axioms margin_gt_two_robust_to_reward_discount
#print axioms fabrication_never_beats_abstaining
#print axioms linearity_of_expectation
#print axioms honest_maximizes_total
#print axioms any_fabrication_strictly_loses
#print axioms break_underdeclared_cost
#print axioms break_underdeclared_cost_runtime
#print axioms break_underdeclared_cost_thresholds
#print axioms break_reference_workload_underdeclared
#print axioms break_zero_detection
#print axioms break_partial_detection_runtime
#print axioms break_release_path_collateralOnly
#print axioms break_unpriced_bypass
#print axioms break_unpriced_task_runtime
#print axioms latent_saturating_conversion
#print axioms latent_saturating_conversion_u64
#print axioms saturation_unreachable_for_admitted_priced_task
#print axioms fabrication_worse_whenever_honest_work_pays
#print axioms break_partial_detection_profitable_runtime
#print axioms break_admitted_task_not_individually_rational
#print axioms break_bond_only_concurrency
#print axioms margin_one_not_robust_to_reward_discount
#print axioms runtime_bond_inequality
#print axioms runtime_bond_inequality_iff
#print axioms runtime_admission_iff
#print axioms runtime_admitted_collateral
#print axioms bond_inequality_deters_single_commitment

#print axioms creditedReward_cases
#print axioms spec54_fabrication_never_beats_abstaining
#print axioms spec54_fabrication_strictly_loses_money
#print axioms halted_fabrication_loses

end FlchainFormal.Collateral
