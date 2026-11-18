import FlchainFormal.Params

/-!
# Reward settlement and the live quality factor (FLChain spec 52 / FL protocol 13)

Transcribed from the repository at commit
`22d75cffca3e59922edfa3c8cf82b55a0dc6c469`:

* `chain/pallets/rewards/src/contribution.rs:227-249` — `quality_factor_bps`
  (the LIVE settlement factor; `score_multiplier` at :188 is used only by the
  opt-in `contribution_weights` helper and is not modelled here);
* `chain/pallets/rewards/src/lib.rs:2137-2226` — scoring inputs, payout loop,
  pool decrement; `:1529-1545` — residue burn; `:2417-2498` — pool funding;
* `chain/pallets/task-registry/src/lib.rs:2271-2310` — `draw_task_reward`;
  `:2435-2447` — `note_worker_audit` (reliability EMA).

Conventions.  Amounts and bps are `Nat`; the two signed inputs (loss delta,
alignment) are `Int`.  Rust `/` on signed integers truncates toward zero, so
signed divisions are transcribed with `Int.tdiv`, never Lean's flooring `/`.
`u128` saturation is modelled explicitly where the Rust uses `saturating_*`.

This file contains THEOREMS (hold under the hypotheses written in the
statement), BREAKS (machine-checked counterexamples to a property one would
want or that the docs suggest; names end in `_break`) and, at the end, a list
of what the model does not cover.
-/

namespace FlchainFormal.Rewards

open FlchainFormal.Params

/-! ## 0. Constants not present in `Params.lean` -/

/-- `MaxLossDeltaMilli = ConstU32<1_000>` (chain/runtime/src/lib.rs:1046). -/
def maxLossDeltaMilli : Nat := 1000

/-- `InitialWorkerReliabilityBps = ConstU16<5_000>` (chain/runtime/src/lib.rs:584). -/
def initialWorkerReliabilityBps : Nat := 5000

/-- `MinTaskRewardBudget = ConstU128<10_000>` (chain/runtime/src/lib.rs:620).
`create_task` only checks `reward_budget >= MinTaskRewardBudget`
(chain/pallets/task-registry/src/lib.rs:1164-1167); there is no divisibility
requirement against `BaseRewardPerCommitment`. -/
def minTaskRewardBudget : Nat := 10000

/-- `u128::MAX`, the saturation point of `saturating_mul` on balances. -/
def u128Max : Nat := 340282366920938463463374607431768211455

example : u128Max = 2 ^ 128 - 1 := by decide

/-! ## 1. Performance factor -/

/-- `max_loss_delta_milli.max(1)` (chain/pallets/rewards/src/contribution.rs:238).  The clip bound is
never zero, so the penalty divisor is positive. -/
def maxDelta (M : Nat) : Nat := max M 1

/-- Rust `Ord::clamp(lo, hi)`: `if x < lo {lo} else if x > hi {hi} else {x}`.
All three call sites have `lo ≤ hi`. -/
def clampInt (lo hi x : Int) : Int := if x < lo then lo else if hi < x then hi else x

/-- `delta = i128::from(score.loss_delta_milli).clamp(-max_delta, max_delta)`
(chain/pallets/rewards/src/contribution.rs:239). -/
def clippedDelta (M : Nat) (d : Int) : Int :=
  clampInt (-(maxDelta M : Int)) (maxDelta M : Int) d

/-- `alignment = i128::from(score.alignment_bps).clamp(-10_000, 10_000)`
(chain/pallets/rewards/src/contribution.rs:240). -/
def clippedAlignment (a : Int) : Int := clampInt (-10000) 10000 a

/-- `shortfall = if delta >= 0 { 10_000 - alignment } else { 10_000 + alignment }`
(chain/pallets/rewards/src/contribution.rs:241-245), on the clipped values. -/
def shortfall (M : Nat) (d a : Int) : Int :=
  if 0 ≤ clippedDelta M d then 10000 - clippedAlignment a else 10000 + clippedAlignment a

/-- `penalty = delta.abs() * shortfall * 6_000 / (max_delta * 10_000)`
(chain/pallets/rewards/src/contribution.rs:246).  Plain (non-saturating) `i128` arithmetic, multiplication
first, then ONE truncating division.  Both operands are non-negative
(`penalty_eq`), so truncation is a floor; `no_overflow_i128` shows the product
fits. -/
def penalty (M : Nat) (d a : Int) : Int :=
  Int.tdiv (((clippedDelta M d).natAbs : Int) * shortfall M d a * 6000)
    ((maxDelta M : Int) * 10000)

/-- `performance = (10_000 - penalty).clamp(2_500, 10_000)` (chain/pallets/rewards/src/contribution.rs:247),
before the `as u128` cast. -/
def performanceBps (M : Nat) (d a : Int) : Int :=
  clampInt 2500 10000 (10000 - penalty M d a)

/-! ### Natural-number mirror (proved equal to the transcription) -/

/-- `|delta|` after clipping, as a natural number. -/
def absDelta (M : Nat) (d : Int) : Nat := (clippedDelta M d).natAbs

/-- The shortfall as a natural number (it is never negative, `shortfall_bounds`). -/
def shortfallNat (M : Nat) (d a : Int) : Nat := (shortfall M d a).toNat

/-- Floor-division form of `penalty`. -/
def penaltyNat (M : Nat) (d a : Int) : Nat :=
  absDelta M d * shortfallNat M d a * 6000 / (maxDelta M * 10000)

/-- Natural-number form of `performanceBps`; the upper clamp is vacuous because
the penalty is non-negative. -/
def performanceNat (M : Nat) (d a : Int) : Nat := max 2500 (10000 - penaltyNat M d a)

theorem maxDelta_pos (M : Nat) : 0 < maxDelta M := by
  unfold maxDelta; omega

theorem clampInt_bounds {lo hi : Int} (x : Int) (h : lo ≤ hi) :
    lo ≤ clampInt lo hi x ∧ clampInt lo hi x ≤ hi := by
  unfold clampInt; omega

theorem shortfall_bounds (M : Nat) (d a : Int) :
    0 ≤ shortfall M d a ∧ shortfall M d a ≤ 20000 := by
  simp only [shortfall, clippedAlignment, clampInt]; omega

theorem absDelta_le (M : Nat) (d : Int) : absDelta M d ≤ maxDelta M := by
  simp only [absDelta, clippedDelta, clampInt]; omega

theorem shortfallNat_le (M : Nat) (d a : Int) : shortfallNat M d a ≤ 20000 := by
  have h := shortfall_bounds M d a
  unfold shortfallNat; omega

/-- The signed truncating division of the Rust code is a natural floor division. -/
theorem penalty_eq (M : Nat) (d a : Int) : penalty M d a = (penaltyNat M d a : Int) := by
  have hs := (shortfall_bounds M d a).1
  unfold penalty penaltyNat absDelta shortfallNat
  rw [Int.ofNat_tdiv, Int.natCast_mul, Int.natCast_mul, Int.natCast_mul,
    Int.toNat_of_nonneg hs]
  rfl

/-- Bridge: the transcription equals its natural-number mirror. -/
theorem performanceBps_eq (M : Nat) (d a : Int) :
    performanceBps M d a = (performanceNat M d a : Int) := by
  unfold performanceBps performanceNat clampInt
  rw [penalty_eq]
  omega

theorem performance_toNat (M : Nat) (d a : Int) :
    (performanceBps M d a).toNat = performanceNat M d a := by
  rw [performanceBps_eq]; omega

theorem performanceNat_range (M : Nat) (d a : Int) :
    2500 ≤ performanceNat M d a ∧ performanceNat M d a ≤ 10000 := by
  unfold performanceNat; omega

/-- **T1.** The performance factor always lies in `[2500, 10000]`, for every
clip bound and every (even out-of-range) signed input. -/
theorem performance_range (M : Nat) (d a : Int) :
    2500 ≤ performanceBps M d a ∧ performanceBps M d a ≤ 10000 := by
  unfold performanceBps
  exact clampInt_bounds _ (by decide)

/-- **T2.** Neutral input (`d = 0`) gives exactly 10000 whatever the alignment. -/
theorem performance_neutral (M : Nat) (a : Int) : performanceBps M 0 a = 10000 := by
  have h : penaltyNat M 0 a = 0 := by
    have h0 : absDelta M 0 = 0 := by
      simp only [absDelta, clippedDelta, clampInt]; omega
    unfold penaltyNat
    rw [h0, Nat.zero_mul, Nat.zero_mul, Nat.zero_div]
  rw [performanceBps_eq]
  unfold performanceNat
  omega

/-- **T3.** Exact characterisation of full marks: the factor is 10000 iff the
floored penalty is zero, i.e. iff `|δ| · s · 6000 < max(M,1) · 10000`
(equivalently `3·|δ|·s < 5·max(M,1)`).  This covers `d = 0`, zero shortfall
(`a ≥ 10000` on a non-negative round, `a ≤ -10000` on a negative round), AND a
rounding dead zone of small non-zero products. -/
theorem performance_full_iff (M : Nat) (d a : Int) :
    performanceBps M d a = 10000 ↔
      absDelta M d * shortfallNat M d a * 6000 < maxDelta M * 10000 := by
  have hpos : 0 < maxDelta M * 10000 := Nat.mul_pos (maxDelta_pos M) (by decide)
  have hz : penaltyNat M d a = 0 ↔
      absDelta M d * shortfallNat M d a * 6000 < maxDelta M * 10000 := by
    unfold penaltyNat
    rw [Nat.div_eq_zero_iff]
    omega
  rw [performanceBps_eq, ← hz]
  unfold performanceNat
  omega

/-- Zero shortfall gives full marks at any delta. -/
theorem performance_full_of_zero_shortfall (M : Nat) (d a : Int)
    (h : shortfall M d a = 0) : performanceBps M d a = 10000 := by
  rw [performance_full_iff]
  have hs : shortfallNat M d a = 0 := by unfold shortfallNat; omega
  have hpos : 0 < maxDelta M * 10000 := Nat.mul_pos (maxDelta_pos M) (by decide)
  rw [hs, Nat.mul_zero, Nat.zero_mul]
  exact hpos

/-- Core monotonicity: a larger `|δ|·s` product never yields a larger factor. -/
theorem performance_le_of_product_le (M : Nat) (d a d' a' : Int)
    (h : absDelta M d * shortfallNat M d a ≤ absDelta M d' * shortfallNat M d' a') :
    performanceBps M d' a' ≤ performanceBps M d a := by
  have hp : penaltyNat M d a ≤ penaltyNat M d' a' :=
    Nat.div_le_div_right (Nat.mul_le_mul_right 6000 h)
  rw [performanceBps_eq, performanceBps_eq]
  unfold performanceNat
  omega

/-- **T4a.** On non-negative rounds the factor is (weakly) decreasing in `d`
for fixed alignment. -/
theorem performance_antitone_useful_delta (M : Nat) (d d' a : Int)
    (h0 : 0 ≤ d) (h : d ≤ d') : performanceBps M d' a ≤ performanceBps M d a := by
  apply performance_le_of_product_le
  have h1 : absDelta M d ≤ absDelta M d' := by
    simp only [absDelta, clippedDelta, clampInt, maxDelta]; omega
  have h2 : shortfallNat M d a = shortfallNat M d' a := by
    simp only [shortfallNat, shortfall, clippedDelta, clampInt, maxDelta]; omega
  rw [h2]
  exact Nat.mul_le_mul_right _ h1

/-- **T4b.** On non-positive rounds the factor is (weakly) decreasing in `|d|`
for fixed alignment. -/
theorem performance_antitone_harmful_delta (M : Nat) (d d' a : Int)
    (h0 : d ≤ 0) (h : d' ≤ d) : performanceBps M d' a ≤ performanceBps M d a := by
  rcases Int.lt_or_eq_of_le h0 with hneg | hzero
  · apply performance_le_of_product_le
    have h1 : absDelta M d ≤ absDelta M d' := by
      simp only [absDelta, clippedDelta, clampInt, maxDelta]; omega
    have h2 : shortfallNat M d a = shortfallNat M d' a := by
      simp only [shortfallNat, shortfall, clippedDelta, clampInt, maxDelta]; omega
    rw [h2]
    exact Nat.mul_le_mul_right _ h1
  · subst hzero
    rw [performance_neutral]
    exact (performance_range M d' a).2

/-- **T5a.** On a non-negative round the factor is (weakly) increasing in the
worker's alignment. -/
theorem performance_monotone_alignment_useful (M : Nat) (d a a' : Int)
    (h0 : 0 ≤ d) (h : a ≤ a') : performanceBps M d a ≤ performanceBps M d a' := by
  apply performance_le_of_product_le
  have h2 : shortfallNat M d a' ≤ shortfallNat M d a := by
    simp only [shortfallNat, shortfall, clippedDelta, clippedAlignment, clampInt, maxDelta]
    omega
  exact Nat.mul_le_mul_left _ h2

/-- **T5b.** On a negative round the factor is (weakly) DEcreasing in the
worker's alignment: pulling with a harmful round is what is discounted. -/
theorem performance_antitone_alignment_harmful (M : Nat) (d a a' : Int)
    (h0 : d < 0) (h : a ≤ a') : performanceBps M d a' ≤ performanceBps M d a := by
  apply performance_le_of_product_le
  have h2 : shortfallNat M d a ≤ shortfallNat M d a' := by
    simp only [shortfallNat, shortfall, clippedDelta, clippedAlignment, clampInt, maxDelta]
    omega
  exact Nat.mul_le_mul_left _ h2

/-- Every input is weakly dominated by the neutral round: no loss report, or a
zero report, maximises EVERY worker's performance factor. -/
theorem performance_le_neutral (M : Nat) (d a : Int) :
    performanceBps M d a ≤ performanceBps M 0 a := by
  rw [performance_neutral]; exact (performance_range M d a).2

/-- **T6.** ADR 0084 "harmful aligned work is discounted" holds strictly
whenever the clip bound is at most 6000 (runtime: 1000): a negative round and
non-negative alignment always lose at least one bps. -/
theorem harmful_aligned_discounted (M : Nat) (d a : Int)
    (hM : maxDelta M ≤ 6000) (hd : d < 0) (ha : 0 ≤ a) :
    performanceBps M d a < 10000 := by
  have hne : ¬ performanceBps M d a = 10000 := by
    rw [performance_full_iff]
    have h1 : 1 ≤ absDelta M d := by
      simp only [absDelta, clippedDelta, clampInt, maxDelta]; omega
    have h2 : 10000 ≤ shortfallNat M d a := by
      simp only [shortfallNat, shortfall, clippedDelta, clippedAlignment, clampInt, maxDelta]
      omega
    have h3 : 1 * 10000 ≤ absDelta M d * shortfallNat M d a := Nat.mul_le_mul h1 h2
    omega
  have := (performance_range M d a).2
  omega

/-- **T7.** At the runtime clip bound, a strictly useful round discounts every
worker whose alignment is at most 8333 bps. -/
theorem useful_misaligned_discounted_runtime (d a : Int) (hd : 1 ≤ d) (ha : a ≤ 8333) :
    performanceBps maxLossDeltaMilli d a < 10000 := by
  have hne : ¬ performanceBps maxLossDeltaMilli d a = 10000 := by
    rw [performance_full_iff]
    have h1 : 1 ≤ absDelta maxLossDeltaMilli d := by
      simp only [absDelta, clippedDelta, clampInt, maxDelta, maxLossDeltaMilli]; omega
    have h2 : 1667 ≤ shortfallNat maxLossDeltaMilli d a := by
      simp only [shortfallNat, shortfall, clippedDelta, clippedAlignment, clampInt, maxDelta,
        maxLossDeltaMilli]
      omega
    have h3 : 1 * 1667 ≤ absDelta maxLossDeltaMilli d * shortfallNat maxLossDeltaMilli d a :=
      Nat.mul_le_mul h1 h2
    have h4 : maxDelta maxLossDeltaMilli = 1000 := by decide
    omega
  have := (performance_range maxLossDeltaMilli d a).2
  omega

/-- **T7'.** A zero-alignment (zero-contribution) worker never loses more than
6000 bps of performance: its factor is at least 4000 on every round (attained
at `|d| = M`, see `signed_delta_monotonicity_break`), and it is 10000 on every
round without a non-zero loss report (`performance_neutral`). -/
theorem free_rider_ge_4000 (M : Nat) (d : Int) : 4000 ≤ performanceBps M d 0 := by
  have hs : shortfallNat M d 0 = 10000 := by
    simp only [shortfallNat, shortfall, clippedAlignment, clampInt]; omega
  have hp : penaltyNat M d 0 ≤ 6000 := by
    unfold penaltyNat
    rw [hs]
    apply Nat.div_le_of_le_mul
    exact Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ (absDelta_le M d))
  rw [performanceBps_eq]
  unfold performanceNat
  omega

/-! ### Breaks for the performance factor -/

/-- **BREAK (strict monotonicity).** Floor division creates a dead zone: a
strictly larger useful delta, or strictly worse alignment, can leave the factor
unchanged at full marks.  Runtime `M = 1000`. -/
theorem strict_monotonicity_break :
    performanceBps maxLossDeltaMilli 0 9000 = performanceBps maxLossDeltaMilli 1 9000 ∧
    performanceBps maxLossDeltaMilli 1 10000 = performanceBps maxLossDeltaMilli 1 8334 := by
  decide

/-- **BREAK (ADR 0084 "useful but poorly aligned work is discounted").** Not
always: with `M = 1000`, a useful round with `d = 1` pays alignment 8334 in
full, and the maximally useful round `d = 1000` pays alignment 9999 in full. -/
theorem useful_poorly_aligned_undiscounted_break :
    performanceBps maxLossDeltaMilli 1 8334 = 10000 ∧
    performanceBps maxLossDeltaMilli 1000 9999 = 10000 := by
  decide

/-- **BREAK (ADR 0084 "harmful aligned work is discounted", general `M`).**
The claim depends on the configured clip bound: at `M = 6001` a harmful round
(`d = -1`) with alignment 0 is paid in full.  (Not reachable at the runtime
value 1000; see `harmful_aligned_discounted`.) -/
theorem harmful_aligned_undiscounted_large_M_break :
    performanceBps 6001 (-1) 0 = 10000 := by
  decide

/-- **BREAK (monotonicity in the signed loss delta).** The factor peaks at
`d = 0`: a zero-contribution worker (`a = 0`) is paid 10000 bps on a neutral
round but only 4000 bps when the round is maximally USEFUL (and 4000 when it is
maximally harmful).  A better round outcome lowers the imperfectly aligned
worker's payout. -/
theorem signed_delta_monotonicity_break :
    performanceBps maxLossDeltaMilli 0 0 = 10000 ∧
    performanceBps maxLossDeltaMilli 1000 0 = 4000 ∧
    performanceBps maxLossDeltaMilli (-1000) 0 = 4000 := by
  decide

/-- Sharpness of the range: both endpoints are attained at the runtime bound. -/
theorem performance_range_tight :
    performanceBps maxLossDeltaMilli 1000 (-10000) = 2500 ∧
    performanceBps maxLossDeltaMilli 1000 10000 = 10000 ∧
    performanceBps maxLossDeltaMilli (-1000) 10000 = 2500 ∧
    performanceBps maxLossDeltaMilli (-1000) (-10000) = 10000 := by
  decide

/-! ### Worker-epoch averaging of the two signals (chain/pallets/rewards/src/lib.rs:2157-2189) -/

/-- `loss_delta_milli` fed to `quality_factor_bps`: each clean sketch task's
committee-median delta is clamped to `±max(M,1)`, summed (`i64::saturating_add`,
cannot saturate for ≤ 16 tasks) and divided by the count with truncating `i64`
division; no reporting task gives 0 (chain/pallets/rewards/src/lib.rs:2157-2171).  The list holds
only the tasks for which `RoundLoss::loss_delta_milli` returned `Some`. -/
def avgDelta (M : Nat) (ds : List Int) : Int :=
  if ds.length = 0 then 0
  else Int.tdiv (ds.map (clippedDelta M)).sum (ds.length : Int)

/-- `alignment_bps` fed to `quality_factor_bps`: truncating mean over the clean
sketch tasks that have an alignment record; NO record gives the neutral 10000,
not 0 (chain/pallets/rewards/src/lib.rs:2173-2189). -/
def avgAlignment (as : List Int) : Int :=
  if as.length = 0 then 10000 else Int.tdiv as.sum (as.length : Int)

/-- **T8.** A worker with no loss report and no alignment record is scored at
full performance. -/
theorem no_signal_is_full_performance (M : Nat) :
    performanceBps M (avgDelta M []) (avgAlignment []) = 10000 := by
  have h : avgDelta M [] = 0 := by simp [avgDelta]
  rw [h]; exact performance_neutral M _

/-- **BREAK (cross-task cancellation).** The signals are averaged across a
worker's tasks BEFORE the absolute value and sign split.  A worker that pulls
against a maximally useful round on one task and with a maximally harmful round
on another scores the floor (2500) on each task taken alone, but 10000 once the
two tasks are averaged in the same epoch number. -/
theorem cross_task_cancellation_break :
    performanceBps maxLossDeltaMilli 1000 (-10000) = 2500 ∧
    performanceBps maxLossDeltaMilli (-1000) 10000 = 2500 ∧
    performanceBps maxLossDeltaMilli
      (avgDelta maxLossDeltaMilli [1000, -1000]) (avgAlignment [-10000, 10000]) = 10000 := by
  decide

/-- **BREAK (cross-task cancellation, free-rider form).** A zero-alignment
worker earns 4000 on a useful round alone and 4000 on a harmful round alone,
but 10000 when both fall in one worker-epoch. -/
theorem free_rider_cancellation_break :
    performanceBps maxLossDeltaMilli 1000 0 = 4000 ∧
    performanceBps maxLossDeltaMilli (-1000) 0 = 4000 ∧
    performanceBps maxLossDeltaMilli
      (avgDelta maxLossDeltaMilli [1000, -1000]) (avgAlignment [0, 0]) = 10000 := by
  decide

/-! ### The committee lower median (chain/pallets/aggregation/src/lib.rs:3636-3648) -/

/-- Insertion into an ascending list. -/
def insertAsc (x : Int) : List Int → List Int
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insertAsc x ys

/-- Ascending sort (`values.sort_unstable()`; the result of sorting integers
does not depend on the algorithm). -/
def sortAsc (l : List Int) : List Int := l.foldr insertAsc []

/-- `round_loss_median` (chain/pallets/aggregation/src/lib.rs:3636-3648):
`values[(values.len() - 1) / 2]` of the sorted committee reports — the LOWER
median — and `None` when there is no report.  There is no minimum report
count: `do_report_round_loss` only requires the reporter to be on the round's
attestation roster and not to have reported yet (chain/pallets/aggregation/src/lib.rs:3233-3262). -/
def lowerMedian (reports : List Int) : Option Int :=
  (sortAsc reports)[(reports.length - 1) / 2]?

/-- A single report IS the median. -/
theorem single_report_is_median (x : Int) : lowerMedian [x] = some x := by
  simp [lowerMedian, sortAsc, insertAsc]

/-- With two reports the lower one is the median. -/
theorem two_reports_lower_wins (x y : Int) : lowerMedian [x, y] = some (min x y) := by
  simp only [lowerMedian, sortAsc, List.foldr, insertAsc, List.length_cons, List.length_nil]
  split <;> simp <;> omega

/-- **T8'.** With three reports, one arbitrary reporter cannot move the median
outside the range spanned by the other two. -/
theorem one_of_three_within_other_two (h1 h2 x : Int) :
    ∃ m, lowerMedian [h1, h2, x] = some m ∧ min h1 h2 ≤ m ∧ m ≤ max h1 h2 := by
  simp only [lowerMedian, sortAsc, List.foldr, insertAsc, List.length_cons, List.length_nil]
  by_cases a : h2 ≤ x <;> by_cases b : h1 ≤ h2 <;> by_cases c : h1 ≤ x <;>
    simp [insertAsc, a, b, c] <;> omega

/-- **BREAK (loss delta controlled by the lower of two reports).** If the only
other committee report is `+1000`, a second roster member reporting `-1000`
makes the round "harmful"; a worker that pulled AGAINST the round
(`a = -10000`) then moves from the floor 2500 to the full 10000.  With a single
reporter that reporter chooses the delta outright (`single_report_is_median`). -/
theorem second_reporter_flips_factor_break :
    lowerMedian [1000] = some 1000 ∧
    lowerMedian [1000, -1000] = some (-1000) ∧
    performanceBps maxLossDeltaMilli 1000 (-10000) = 2500 ∧
    performanceBps maxLossDeltaMilli (-1000) (-10000) = 10000 := by
  decide

/-! ## 2. Overall quality factor -/

/-- `reliability = 5_000 + u128::from(score.reliability_bps.min(10_000)) / 2`
(chain/pallets/rewards/src/contribution.rs:237).  Floor division by 2. -/
def reliabilityFactor (rel : Nat) : Nat := 5000 + min rel 10000 / 2

/-- `quality_factor_bps` (chain/pallets/rewards/src/contribution.rs:227-249):
`passes = 1 + audit_passes`, `audits = passes + audit_failures`,
result `(passes * reliability * performance / (audits * 10_000)) as u32`.
Plain `u128` arithmetic, all multiplications first, then ONE floor division.
`no_overflow_u128` shows it cannot overflow for `u32` counters; the `as u32`
cast is lossless by `quality_le_10000`. -/
def qualityBps (passes failures rel M : Nat) (d a : Int) : Nat :=
  (1 + passes) * reliabilityFactor rel * (performanceBps M d a).toNat /
    ((1 + passes + failures) * 10000)

theorem reliabilityFactor_range (rel : Nat) :
    5000 ≤ reliabilityFactor rel ∧ reliabilityFactor rel ≤ 10000 := by
  unfold reliabilityFactor; omega

theorem reliabilityFactor_full_iff (rel : Nat) :
    reliabilityFactor rel = 10000 ↔ 10000 ≤ rel := by
  unfold reliabilityFactor; omega

/-- The quality factor never exceeds the performance factor. -/
theorem quality_le_performance (p f rel M : Nat) (d a : Int) :
    qualityBps p f rel M d a ≤ performanceNat M d a := by
  unfold qualityBps
  rw [performance_toNat]
  apply Nat.div_le_of_le_mul
  apply Nat.mul_le_mul_right
  exact Nat.mul_le_mul (by omega) (reliabilityFactor_range rel).2

/-- The quality factor never exceeds the reliability factor. -/
theorem quality_le_reliabilityFactor (p f rel M : Nat) (d a : Int) :
    qualityBps p f rel M d a ≤ reliabilityFactor rel := by
  unfold qualityBps
  rw [performance_toNat]
  apply Nat.div_le_of_le_mul
  rw [Nat.mul_right_comm]
  apply Nat.mul_le_mul_right
  exact Nat.mul_le_mul (by omega) (performanceNat_range M d a).2

/-- **T9.** The overall quality factor never exceeds 10000 bps, for all inputs. -/
theorem quality_le_10000 (p f rel M : Nat) (d a : Int) :
    qualityBps p f rel M d a ≤ bpsDenom :=
  Nat.le_trans (quality_le_performance p f rel M d a) (performanceNat_range M d a).2

/-- **T10.** With no recorded failures the pass count cancels exactly: the
factor is `reliability · performance / 10000`. -/
theorem quality_no_failures (p rel M : Nat) (d a : Int) :
    qualityBps p 0 rel M d a = reliabilityFactor rel * performanceNat M d a / 10000 := by
  unfold qualityBps
  rw [performance_toNat, Nat.add_zero, Nat.mul_assoc]
  exact Nat.mul_div_mul_left _ _ (by omega)

/-- **T10'.** With no failures the factor does not depend on how many audits
were passed — in particular an audited-and-passed worker and a never-audited
worker with the same reliability and signals get the same factor. -/
theorem quality_independent_of_passes (p rel M : Nat) (d a : Int) :
    qualityBps p 0 rel M d a = qualityBps 0 0 rel M d a := by
  rw [quality_no_failures, quality_no_failures]

/-- **T11.** Minimum with no failures: 1250 bps (attained, `quality_min_attained`). -/
theorem quality_ge_1250_no_failures (p rel M : Nat) (d a : Int) :
    1250 ≤ qualityBps p 0 rel M d a := by
  rw [quality_no_failures]
  have h : 5000 * 2500 ≤ reliabilityFactor rel * performanceNat M d a :=
    Nat.mul_le_mul (reliabilityFactor_range rel).1 (performanceNat_range M d a).1
  omega

theorem quality_min_attained :
    qualityBps 0 0 0 maxLossDeltaMilli 1000 (-10000) = 1250 := by
  decide

/-- The global minimum is 0: enough recorded failures floor the factor to zero
even at full reliability and performance. -/
theorem quality_can_be_zero :
    qualityBps 0 10000 10000 maxLossDeltaMilli 0 10000 = 0 ∧
    qualityBps 0 1250 0 maxLossDeltaMilli 1000 (-10000) = 0 := by
  decide

/-- **T12.** Exact characterisation of the full factor: 10000 bps iff there are
no recorded failures, the stored reliability is at least 10000 and the
performance factor is 10000. -/
theorem quality_full_iff (p f rel M : Nat) (d a : Int) :
    qualityBps p f rel M d a = 10000 ↔
      f = 0 ∧ 10000 ≤ rel ∧ performanceBps M d a = 10000 := by
  have hR := reliabilityFactor_range rel
  have hP := performanceNat_range M d a
  constructor
  · intro h
    have hle : 10000 * ((1 + p + f) * 10000) ≤
        (1 + p) * reliabilityFactor rel * (performanceBps M d a).toNat := by
      have hpos : 0 < (1 + p + f) * 10000 := by omega
      have := (Nat.le_div_iff_mul_le (x := 10000) hpos).mp (Nat.le_of_eq h.symm)
      exact this
    rw [performance_toNat, Nat.mul_assoc] at hle
    have hRP : reliabilityFactor rel * performanceNat M d a ≤ 10000 * 10000 :=
      Nat.mul_le_mul hR.2 hP.2
    have hup : (1 + p) * (reliabilityFactor rel * performanceNat M d a) ≤
        (1 + p) * (10000 * 10000) := Nat.mul_le_mul_left _ hRP
    have hf : f = 0 := by omega
    subst hf
    have hcore : 10000 * 10000 ≤ reliabilityFactor rel * performanceNat M d a := by
      have h2 : (1 + p) * (10000 * 10000) ≤
          (1 + p) * (reliabilityFactor rel * performanceNat M d a) := by omega
      exact Nat.le_of_mul_le_mul_left h2 (by omega)
    have hRfull : reliabilityFactor rel = 10000 := by
      rcases Nat.lt_or_ge (reliabilityFactor rel) 10000 with hlt | hge
      · have : reliabilityFactor rel * performanceNat M d a ≤ 9999 * 10000 :=
          Nat.mul_le_mul (by omega) hP.2
        omega
      · omega
    have hPfull : performanceNat M d a = 10000 := by
      rcases Nat.lt_or_ge (performanceNat M d a) 10000 with hlt | hge
      · have : reliabilityFactor rel * performanceNat M d a ≤ 10000 * 9999 :=
          Nat.mul_le_mul hR.2 (by omega)
        omega
      · omega
    refine ⟨rfl, (reliabilityFactor_full_iff rel).mp hRfull, ?_⟩
    rw [performanceBps_eq, hPfull]; rfl
  · rintro ⟨hf, hrel, hperf⟩
    subst hf
    have hPfull : performanceNat M d a = 10000 := by
      rw [performanceBps_eq] at hperf; omega
    rw [quality_no_failures, (reliabilityFactor_full_iff rel).mpr hrel, hPfull]

/-- The factor is (weakly) decreasing in the recorded failure count. -/
theorem quality_antitone_failures (p f f' rel M : Nat) (d a : Int) (h : f ≤ f') :
    qualityBps p f' rel M d a ≤ qualityBps p f rel M d a := by
  unfold qualityBps
  exact Nat.div_le_div_left (Nat.mul_le_mul_right _ (by omega)) (by omega)

/-- Floor-division comparison of two scaled fractions by cross-multiplication. -/
theorem div_le_div_of_cross {a b a' b' X K : Nat} (hb : 0 < b) (hb' : 0 < b') (hK : 0 < K)
    (h : a * b' ≤ a' * b) : a * X / (b * K) ≤ a' * X / (b' * K) := by
  rw [Nat.le_div_iff_mul_le (Nat.mul_pos hb' hK)]
  have hq : a * X / (b * K) * (b * K) ≤ a * X := Nat.div_mul_le_self _ _
  have key : b * (a * X / (b * K) * (b' * K)) ≤ b * (a' * X) :=
    calc b * (a * X / (b * K) * (b' * K))
        = a * X / (b * K) * (b * K) * b' := by ac_rfl
      _ ≤ a * X * b' := Nat.mul_le_mul_right _ hq
      _ = a * b' * X := by ac_rfl
      _ ≤ a' * b * X := Nat.mul_le_mul_right _ h
      _ = b * (a' * X) := by ac_rfl
  exact Nat.le_of_mul_le_mul_left key hb

/-- **T13.** The factor is (weakly) increasing in the pass count: extra passes
only dilute recorded failures; with zero failures they do nothing
(`quality_independent_of_passes`). -/
theorem quality_monotone_passes (p p' f rel M : Nat) (d a : Int) (h : p ≤ p') :
    qualityBps p f rel M d a ≤ qualityBps p' f rel M d a := by
  unfold qualityBps
  rw [Nat.mul_assoc, Nat.mul_assoc]
  apply div_le_div_of_cross (by omega) (by omega) (by decide)
  have e1 : (1 + p) * (1 + p' + f) = (1 + p) * (1 + p') + (1 + p) * f := Nat.mul_add _ _ _
  have e2 : (1 + p') * (1 + p + f) = (1 + p') * (1 + p) + (1 + p') * f := Nat.mul_add _ _ _
  have e3 : (1 + p) * (1 + p') = (1 + p') * (1 + p) := Nat.mul_comm _ _
  have e4 : (1 + p) * f ≤ (1 + p') * f := Nat.mul_le_mul_right _ (by omega)
  rw [e1, e2, e3]
  exact Nat.add_le_add_left e4 _

/-- **T14 (i128 width).** For a `u32` clip bound the penalty numerator and
divisor stay far below `i128::MAX`, so the unbounded `Int` model is exact
(the `i32` inputs are clipped first, so their width is irrelevant). -/
theorem no_overflow_i128 (M : Nat) (d a : Int) (hM : M < 2 ^ 32) :
    absDelta M d * shortfallNat M d a * 6000 < 2 ^ 127 ∧ maxDelta M * 10000 < 2 ^ 127 := by
  have hm : maxDelta M ≤ 2 ^ 32 := by unfold maxDelta; omega
  have h1 : absDelta M d * shortfallNat M d a ≤ 2 ^ 32 * 20000 :=
    Nat.mul_le_mul (Nat.le_trans (absDelta_le M d) hm) (shortfallNat_le M d a)
  omega

/-- **T14 (u128 width).** For `u32` audit counters the quality numerator and
divisor stay far below `u128::MAX`, so the unbounded `Nat` model is exact. -/
theorem no_overflow_u128 (p f rel M : Nat) (d a : Int) (hp : p < 2 ^ 32) (hf : f < 2 ^ 32) :
    (1 + p) * reliabilityFactor rel * performanceNat M d a ≤ u128Max ∧
    (1 + p + f) * 10000 ≤ u128Max := by
  have h1 : (1 + p) * reliabilityFactor rel ≤ 2 ^ 32 * 10000 :=
    Nat.mul_le_mul (by omega) (reliabilityFactor_range rel).2
  have h2 : (1 + p) * reliabilityFactor rel * performanceNat M d a ≤ 2 ^ 32 * 10000 * 10000 :=
    Nat.mul_le_mul h1 (performanceNat_range M d a).2
  unfold u128Max
  omega

/-! ## 3. Reliability: what a worker can actually reach -/

/-- `note_worker_audit` (chain/pallets/task-registry/src/lib.rs:2435-2447): an exponential moving
average `((current * 7 + target) / 8).min(10_000)` with `target = 10_000` on a
passed audit and `0` on a failed one; `u32` arithmetic, floor division.  This
and registration (which copies the previous value or stamps the initial one,
chain/pallets/task-registry/src/lib.rs:1082-1085) are the only writers of the stored
reliability. -/
def reliabilityStep (r : Nat) (passed : Bool) : Nat :=
  min ((r * 7 + (if passed then 10000 else 0)) / 8) 10000

/-- Stored reliability after a sequence of audit verdicts. -/
def reliabilityAfter (r0 : Nat) (verdicts : List Bool) : Nat :=
  verdicts.foldl reliabilityStep r0

theorem reliabilityStep_le_9993 (r : Nat) (b : Bool) (h : r ≤ 9993) :
    reliabilityStep r b ≤ 9993 := by
  unfold reliabilityStep
  cases b <;> simp <;> omega

/-- 9993 is a fixed point of the passing step: the floor stops the average
seven bps short of 10000. -/
theorem reliability_fixed_point : reliabilityStep 9993 true = 9993 := by decide

/-- **T15.** Starting at or below 9993, NO sequence of audit verdicts lifts the
stored reliability above 9993. -/
theorem reliability_never_exceeds_9993 (r0 : Nat) (verdicts : List Bool) (h : r0 ≤ 9993) :
    reliabilityAfter r0 verdicts ≤ 9993 := by
  unfold reliabilityAfter
  induction verdicts generalizing r0 with
  | nil => exact h
  | cons b bs ih => exact ih _ (reliabilityStep_le_9993 r0 b h)

/-- **BREAK (docs: "neutral/full-reliability work earns the full funded base").**
The premise is unreachable at the runtime constants.  A worker registered at
`InitialWorkerReliabilityBps = 5000` has, after ANY audit history, a quality
factor of at most 9996 bps — never 10000 — whatever its pass count, round
delta and alignment. -/
theorem full_quality_unreachable_break (p f M : Nat) (d a : Int) (verdicts : List Bool) :
    qualityBps p f (reliabilityAfter initialWorkerReliabilityBps verdicts) M d a ≤ 9996 := by
  have hr := reliability_never_exceeds_9993 initialWorkerReliabilityBps verdicts (by decide)
  have h1 := quality_le_reliabilityFactor p f
    (reliabilityAfter initialWorkerReliabilityBps verdicts) M d a
  unfold reliabilityFactor at h1
  omega

/-- A freshly registered, never-audited worker with neutral signals is at 7500
bps, and one passed audit moves it to 7812. -/
theorem fresh_worker_quality :
    qualityBps 0 0 initialWorkerReliabilityBps maxLossDeltaMilli 0 10000 = 7500 ∧
    qualityBps 1 0 (reliabilityAfter initialWorkerReliabilityBps [true])
      maxLossDeltaMilli 0 10000 = 7812 := by
  decide

/-! ## 4. Payout and settlement -/

/-- `u128::saturating_mul`. -/
def satMul (a b : Nat) : Nat := min (a * b) u128Max

/-- The uncapped reward (chain/pallets/rewards/src/lib.rs:2199-2202):
`Base.saturating_mul(commitment_count).saturating_mul(quality).saturating_div(10_000)`.
Multiplications first (saturating at `u128::MAX`), then ONE floor division. -/
def uncappedReward (base count quality : Nat) : Nat :=
  satMul (satMul base count) quality / 10000

/-- The reward actually paid (chain/pallets/rewards/src/lib.rs:2199-2203): the uncapped amount
capped by the pool remaining at this point of the settlement loop. -/
def reward (base count quality pool : Nat) : Nat :=
  min (uncappedReward base count quality) pool

/-- **T16.** No payout exceeds the pool remaining when it is computed. -/
theorem reward_le_pool (base count quality pool : Nat) :
    reward base count quality pool ≤ pool :=
  Nat.min_le_right _ _

/-- **T17.** With `quality ≤ 10000` no payout exceeds `base × commitments`,
including in the saturating regime. -/
theorem uncappedReward_le_base_mul_count (base count quality : Nat) (hq : quality ≤ 10000) :
    uncappedReward base count quality ≤ base * count := by
  unfold uncappedReward
  apply Nat.div_le_of_le_mul
  have h1 : satMul (satMul base count) quality ≤ satMul base count * quality := by
    unfold satMul; exact Nat.min_le_left _ _
  have h2 : satMul base count * quality ≤ satMul base count * 10000 :=
    Nat.mul_le_mul_left _ hq
  have h3 : satMul base count ≤ base * count := by
    unfold satMul; exact Nat.min_le_left _ _
  have h4 : satMul base count * 10000 ≤ base * count * 10000 := Nat.mul_le_mul_right _ h3
  omega

theorem reward_le_base_mul_count (base count quality pool : Nat) (hq : quality ≤ 10000) :
    reward base count quality pool ≤ base * count :=
  Nat.le_trans (Nat.min_le_left _ _) (uncappedReward_le_base_mul_count base count quality hq)

/-- Without saturation the uncapped reward is the documented formula. -/
theorem uncappedReward_eq (base count quality : Nat)
    (hno : base * count * 10000 ≤ u128Max) (hq : quality ≤ 10000) :
    uncappedReward base count quality = base * count * quality / 10000 := by
  have h1 : base * count ≤ u128Max :=
    Nat.le_trans (Nat.le_mul_of_pos_right _ (by decide)) hno
  have h2 : base * count * quality ≤ u128Max :=
    Nat.le_trans (Nat.mul_le_mul_left _ hq) hno
  unfold uncappedReward satMul
  rw [Nat.min_eq_left h1, Nat.min_eq_left h2]

/-- The runtime base (100) and a `u32` commitment count never saturate. -/
theorem runtime_no_saturation (count : Nat) (hc : count < 2 ^ 32) :
    baseRewardPerCommitment * count * 10000 ≤ u128Max := by
  unfold baseRewardPerCommitment u128Max; omega

/-- The uncapped reward is monotone in the quality factor (also when saturating). -/
theorem uncappedReward_mono_quality (base count q q' : Nat) (h : q ≤ q') :
    uncappedReward base count q ≤ uncappedReward base count q' := by
  unfold uncappedReward
  apply Nat.div_le_div_right
  have h1 : satMul base count * q ≤ satMul base count * q' := Nat.mul_le_mul_left _ h
  unfold satMul at h1 ⊢
  omega

/-- A full quality factor pays exactly `base × commitments`. -/
theorem uncappedReward_full (base count : Nat) (hno : base * count * 10000 ≤ u128Max) :
    uncappedReward base count 10000 = base * count := by
  rw [uncappedReward_eq base count 10000 hno (Nat.le_refl _)]
  exact Nat.mul_div_cancel _ (by decide)

/-- **T18 (rounding of the payout).** The floor division loses strictly less
than one balance unit per worker-epoch payout:
`10000·payout ≤ base·count·quality < 10000·(payout + 1)`. -/
theorem uncappedReward_rounding (base count quality : Nat)
    (hno : base * count * 10000 ≤ u128Max) (hq : quality ≤ 10000) :
    uncappedReward base count quality * 10000 ≤ base * count * quality ∧
    base * count * quality < (uncappedReward base count quality + 1) * 10000 := by
  rw [uncappedReward_eq base count quality hno hq]
  refine ⟨Nat.div_mul_le_self _ _, ?_⟩
  have := Nat.lt_mul_div_succ (base * count * quality) (b := 10000) (by decide)
  omega

/-- At the runtime base and ONE commitment the payout is `quality / 100`: the
payout resolves quality only in whole percent, and any discount of 1..100 bps
costs one full unit (1 % of the base). -/
theorem runtime_single_commitment_payout (quality : Nat) (hq : quality ≤ 10000) :
    uncappedReward baseRewardPerCommitment 1 quality = quality / 100 := by
  rw [uncappedReward_eq _ _ _ (runtime_no_saturation 1 (by decide)) hq]
  unfold baseRewardPerCommitment
  omega

/-- Splitting commitments across identities with the same quality factor never
gains from rounding. -/
theorem uncappedReward_split_le (base c1 c2 quality : Nat)
    (hno : base * (c1 + c2) * 10000 ≤ u128Max) (hq : quality ≤ 10000) :
    uncappedReward base c1 quality + uncappedReward base c2 quality ≤
      uncappedReward base (c1 + c2) quality := by
  have e : base * (c1 + c2) = base * c1 + base * c2 := Nat.mul_add _ _ _
  have hno1 : base * c1 * 10000 ≤ u128Max := by
    have : base * c1 * 10000 ≤ base * (c1 + c2) * 10000 :=
      Nat.mul_le_mul_right _ (Nat.mul_le_mul_left _ (by omega))
    exact Nat.le_trans this hno
  have hno2 : base * c2 * 10000 ≤ u128Max := by
    have : base * c2 * 10000 ≤ base * (c1 + c2) * 10000 :=
      Nat.mul_le_mul_right _ (Nat.mul_le_mul_left _ (by omega))
    exact Nat.le_trans this hno
  rw [uncappedReward_eq _ _ _ hno1 hq, uncappedReward_eq _ _ _ hno2 hq,
    uncappedReward_eq _ _ _ hno hq, e, Nat.add_mul]
  generalize base * c1 * quality = x
  generalize base * c2 * quality = y
  omega

/-! ### The settlement loop -/

/-- One eligible `(epoch, worker)` entry reaching the payout loop: its account
(as an abstract id), its clean `commitment_count` and its quality factor. -/
structure Entry where
  id : Nat
  count : Nat
  quality : Nat

/-- The uncapped reward of an entry. -/
def entryUncapped (base : Nat) (e : Entry) : Nat := uncappedReward base e.count e.quality

/-- The payout loop (chain/pallets/rewards/src/lib.rs:2195-2226), in the order given:
`reward = uncapped.min(pool_remaining); pool_remaining = pool_remaining.saturating_sub(reward)`.
Returns the `(id, reward)` pairs and the pool left over.  Calling it again on a
later batch with the returned pool models the multi-call crank, because the
pool is re-read from and written back to `EpochRewardPool`
(chain/pallets/rewards/src/lib.rs:2195, 2226). -/
def settle (base : Nat) : Nat → List Entry → List (Nat × Nat) × Nat
  | pool, [] => ([], pool)
  | pool, e :: es =>
    ((e.id, reward base e.count e.quality pool) ::
        (settle base (pool - reward base e.count e.quality pool) es).1,
      (settle base (pool - reward base e.count e.quality pool) es).2)

/-- Sum of all rewards paid by a settlement run. -/
def totalPaid (ps : List (Nat × Nat)) : Nat := (ps.map (·.2)).sum

/-- Total paid to one id. -/
def payoutOf (id : Nat) (ps : List (Nat × Nat)) : Nat :=
  ((ps.filter (fun p => p.1 == id)).map (·.2)).sum

/-- **T19 (conservation).** For ANY list of entries in ANY order, what is paid
plus what is left equals the initial pool exactly. -/
theorem settle_conservation (base pool : Nat) (l : List Entry) :
    totalPaid (settle base pool l).1 + (settle base pool l).2 = pool := by
  induction l generalizing pool with
  | nil => simp [settle, totalPaid]
  | cons e es ih =>
    have h := ih (pool - reward base e.count e.quality pool)
    have hr := reward_le_pool base e.count e.quality pool
    simp only [settle, totalPaid, List.map_cons, List.sum_cons] at h ⊢
    omega

/-- **T19' (no unfunded mint).** The sum of payouts over any sequence of
workers, settled in any order, never exceeds the initial pool. -/
theorem settle_no_unfunded_mint (base pool : Nat) (l : List Entry) :
    totalPaid (settle base pool l).1 ≤ pool := by
  have := settle_conservation base pool l
  omega

/-- Every pair paid out belongs to an entry and is at most that entry's
uncapped amount. -/
theorem settle_payout_le_uncapped (base pool : Nat) (l : List Entry) :
    ∀ p ∈ (settle base pool l).1, ∃ e ∈ l, p.1 = e.id ∧ p.2 ≤ entryUncapped base e := by
  induction l generalizing pool with
  | nil => intro p hp; simp [settle] at hp
  | cons e es ih =>
    intro p hp
    simp only [settle, List.mem_cons] at hp
    rcases hp with hp | hp
    · refine ⟨e, List.mem_cons_self, ?_, ?_⟩
      · rw [hp]
      · rw [hp]; exact Nat.min_le_left _ _
    · obtain ⟨e', he', h1, h2⟩ := ih _ p hp
      exact ⟨e', List.mem_cons_of_mem _ he', h1, h2⟩

/-- **T20 (order independence when funded).** If the pool covers the sum of
uncapped amounts, every entry is paid exactly its own uncapped amount — a
function of that entry alone — and the residue is the difference. -/
theorem settle_funded (base pool : Nat) (l : List Entry)
    (hf : (l.map (entryUncapped base)).sum ≤ pool) :
    (settle base pool l).1 = l.map (fun e => (e.id, entryUncapped base e)) ∧
    (settle base pool l).2 = pool - (l.map (entryUncapped base)).sum := by
  induction l generalizing pool with
  | nil => simp [settle]
  | cons e es ih =>
    simp only [List.map_cons, List.sum_cons] at hf
    have hr : reward base e.count e.quality pool = entryUncapped base e := by
      unfold reward entryUncapped
      exact Nat.min_eq_left (by unfold entryUncapped at hf; omega)
    have h := ih (pool - entryUncapped base e) (by omega)
    simp only [settle, List.map_cons, List.sum_cons, hr]
    refine ⟨by rw [h.1], by rw [h.2]; omega⟩

/-- **T20' (permutation form).** Under the same funding hypothesis, settling any
permutation pays every id the same total. -/
theorem settle_funded_perm (base pool : Nat) (l₁ l₂ : List Entry) (hperm : l₁.Perm l₂)
    (hf : (l₁.map (entryUncapped base)).sum ≤ pool) (id : Nat) :
    payoutOf id (settle base pool l₁).1 = payoutOf id (settle base pool l₂).1 := by
  have hf2 : (l₂.map (entryUncapped base)).sum ≤ pool := by
    rw [← (hperm.map (entryUncapped base)).sum_nat]; exact hf
  rw [(settle_funded base pool l₁ hf).1, (settle_funded base pool l₂ hf2).1]
  unfold payoutOf
  exact (((hperm.map _).filter _).map _).sum_nat

/-- Sufficient funding: if every recorded commitment is backed by a full base
draw (`base × Σ count ≤ pool`) and all factors are ≤ 10000, the pool covers the
sum of uncapped rewards, so the cap in `reward` never binds. -/
theorem full_draws_imply_funded (base pool : Nat) (l : List Entry)
    (hq : ∀ e ∈ l, e.quality ≤ 10000)
    (hpool : base * (l.map (·.count)).sum ≤ pool) :
    (l.map (entryUncapped base)).sum ≤ pool := by
  suffices h : (l.map (entryUncapped base)).sum ≤ base * (l.map (·.count)).sum by omega
  clear hpool
  induction l with
  | nil => simp
  | cons e es ih =>
    have h1 : entryUncapped base e ≤ base * e.count :=
      uncappedReward_le_base_mul_count base e.count e.quality (hq e List.mem_cons_self)
    have h2 := ih (fun e' he' => hq e' (List.mem_cons_of_mem _ he'))
    simp only [List.map_cons, List.sum_cons, Nat.mul_add]
    omega

/-! ### Pool funding (escrow draws) -/

/-- `draw_task_reward` on the non-corrupt path (chain/pallets/task-registry/src/lib.rs:2275-2277):
`draw = requested.min(escrow)`.  A PARTIAL draw is possible. -/
def draw (base escrow : Nat) : Nat := min base escrow

/-- Pool contribution and RECORDED commitment count of `n` successive admitted
commitments against one task escrow (chain/pallets/rewards/src/lib.rs:2421-2431, 2491): each
commitment draws `min(base, escrow)`; a zero draw records nothing; ANY non-zero
draw records one full commitment. -/
def fundEpoch (base : Nat) : Nat → Nat → Nat × Nat
  | _, 0 => (0, 0)
  | escrow, n + 1 =>
    if draw base escrow = 0 then (0, 0)
    else (draw base escrow + (fundEpoch base (escrow - draw base escrow) n).1,
          1 + (fundEpoch base (escrow - draw base escrow) n).2)

/-- If the escrow is a multiple of the base, every recorded commitment is fully
backed: `pool = base × recorded`. -/
theorem fundEpoch_of_multiple (base k n : Nat) (hb : 0 < base) :
    fundEpoch base (base * k) n = (base * min k n, min k n) := by
  induction n generalizing k with
  | zero => simp [fundEpoch]
  | succ n ih =>
    cases k with
    | zero => simp [fundEpoch, draw]
    | succ k =>
      have hd : draw base (base * (k + 1)) = base := by
        unfold draw
        exact Nat.min_eq_left (Nat.le_mul_of_pos_right _ (by omega))
      have hsub : base * (k + 1) - base = base * k := by
        rw [Nat.mul_succ]; omega
      have hmin : min (k + 1) (n + 1) = min k n + 1 := by omega
      have step : fundEpoch base (base * (k + 1)) (n + 1) =
          (base + (fundEpoch base (base * k) n).1, 1 + (fundEpoch base (base * k) n).2) := by
        simp only [fundEpoch]
        rw [hd, hsub]
        simp only [Nat.ne_of_gt hb, ↓reduceIte]
      rw [step, ih k, hmin, Nat.mul_succ, Nat.add_comm base, Nat.add_comm 1]

/-- **BREAK (pool can be short of `base × recorded commitments`).** The repo's
own regression `reward_pool_is_capped_by_task_escrow`
(chain/pallets/rewards/src/tests.rs:2331) is this instance: escrow 150, base
100, three commitments → pool 150 for TWO recorded commitments.  The same tail
arises from a budget of 10050 ≥ `MinTaskRewardBudget` after 99 full draws. -/
theorem short_pool_reachable_break :
    fundEpoch baseRewardPerCommitment 150 3 = (150, 2) ∧
    minTaskRewardBudget ≤ 10050 ∧
    fundEpoch baseRewardPerCommitment (10050 - 99 * baseRewardPerCommitment) 3 = (150, 2) := by
  decide

/-- **BREAK (settlement order matters when the pool is short).** Two workers
with one commitment each and the reachable factor 7812 (one passed audit,
`fresh_worker_quality`) over the short pool of 150: whoever is settled first
gets 78, the other 72.  Worker 1's payout therefore depends on the order. -/
theorem short_pool_order_dependence_break :
    payoutOf 1 (settle baseRewardPerCommitment 150 [⟨1, 1, 7812⟩, ⟨2, 1, 7812⟩]).1 = 78 ∧
    payoutOf 1 (settle baseRewardPerCommitment 150 [⟨2, 1, 7812⟩, ⟨1, 1, 7812⟩]).1 = 72 := by
  decide

/-- The shortfall is not attributed to the commitment whose draw was partial:
it lands on whoever is settled last, here a worker whose uncapped claim (100)
is larger than the one settled first. -/
theorem short_pool_last_settled_bears_shortfall :
    (settle baseRewardPerCommitment 150 [⟨1, 1, 10000⟩, ⟨2, 1, 10000⟩]).1 = [(1, 100), (2, 50)] ∧
    (settle baseRewardPerCommitment 150 [⟨2, 1, 10000⟩, ⟨1, 1, 10000⟩]).1 = [(2, 100), (1, 50)] := by
  decide

/-! ## 5. Self-influence bounds -/

/-- **T21 (loss delta / alignment).** Whatever the committee-median delta and
whatever the worker's alignment, two performance factors differ by at most a
factor `10000 / 2500 = 4` (tight: `performance_range_tight`). -/
theorem performance_gain_le_4 (M : Nat) (d a d' a' : Int) :
    performanceBps M d a ≤ 4 * performanceBps M d' a' := by
  have h1 := (performance_range M d a).2
  have h2 := (performance_range M d' a').1
  omega

/-- **T22 (quality, fixed reliability, no failures).** Moving delta, alignment
and pass count moves the quality factor by at most a factor 4 (plus 3 bps of
floor). -/
theorem quality_gain_le_4_fixed_reliability (p p' rel M : Nat) (d a d' a' : Int) :
    qualityBps p 0 rel M d a ≤ 4 * qualityBps p' 0 rel M d' a' + 3 := by
  rw [quality_no_failures, quality_no_failures]
  have hR := reliabilityFactor_range rel
  have h1 : reliabilityFactor rel * performanceNat M d a ≤ reliabilityFactor rel * 10000 :=
    Nat.mul_le_mul_left _ (performanceNat_range M d a).2
  have h2 : reliabilityFactor rel * 2500 ≤ reliabilityFactor rel * performanceNat M d' a' :=
    Nat.mul_le_mul_left _ (performanceNat_range M d' a').1
  omega

/-- **T23 (quality, no failures, everything movable).** Including reliability
the spread is at most a factor 8 (1250 … 10000). -/
theorem quality_gain_le_8_no_failures (p p' rel rel' M : Nat) (d a d' a' : Int) :
    qualityBps p 0 rel M d a ≤ 8 * qualityBps p' 0 rel' M d' a' := by
  have h1 := quality_le_10000 p 0 rel M d a
  have h2 := quality_ge_1250_no_failures p' rel' M d' a'
  unfold bpsDenom at h1
  omega

/-- **T24 (reliability alone).** The reliability factor moves quality by at most
a factor 2: it is confined to `[5000, 10000]`. -/
theorem reliability_gain_le_2 (rel rel' : Nat) :
    reliabilityFactor rel ≤ 2 * reliabilityFactor rel' := by
  have h1 := (reliabilityFactor_range rel).2
  have h2 := (reliabilityFactor_range rel').1
  omega

/-- **T25 (unaudited fabrication is paid like audited honest work).** The live
factor has no input recording whether training ran.  A worker that is never
selected for audit (`passes = failures = 0`), whose task has no loss report
and no alignment record, is paid exactly `reliability-factor × base ×
commitments / 10000` — the same as a worker that passed any number of audits. -/
theorem unaudited_paid_as_audited (base count p rel M : Nat) :
    uncappedReward base count (qualityBps 0 0 rel M (avgDelta M []) (avgAlignment [])) =
      uncappedReward base count (qualityBps p 0 rel M 0 10000) := by
  have h : avgDelta M [] = 0 := by simp [avgDelta]
  have h' : avgAlignment [] = 10000 := by simp [avgAlignment]
  rw [h, h', quality_independent_of_passes p]

/-- **T25'.** At full stored reliability the unaudited worker collects the
entire funded base (hypothesis `10000 ≤ rel`; see
`full_quality_unreachable_break` for why this is not reachable from the
runtime's initial reliability). -/
theorem unaudited_full_reliability_collects_full_base (base count rel M : Nat) (a : Int)
    (hrel : 10000 ≤ rel) (hno : base * count * 10000 ≤ u128Max) :
    uncappedReward base count (qualityBps 0 0 rel M 0 a) = base * count := by
  have hq : qualityBps 0 0 rel M 0 a = 10000 :=
    (quality_full_iff 0 0 rel M 0 a).mpr ⟨rfl, hrel, performance_neutral M a⟩
  rw [hq]
  exact uncappedReward_full base count hno

/-- **T25''.** What an unaudited worker actually collects at the runtime
constants: 75 of 100 when freshly registered, and at most 99 of 100 per single
commitment after any audit history. -/
theorem unaudited_runtime_payout :
    uncappedReward baseRewardPerCommitment 1
      (qualityBps 0 0 initialWorkerReliabilityBps maxLossDeltaMilli 0 10000) = 75 := by
  decide

/-- Any factor of at most 9996 bps pays strictly less than `base × commitments`,
for every positive funded amount. -/
theorem below_9996_pays_less_than_base (base count quality : Nat)
    (hno : base * count * 10000 ≤ u128Max) (hq : quality ≤ 9996) (hpos : 1 ≤ base * count) :
    uncappedReward base count quality < base * count := by
  rw [uncappedReward_eq base count quality hno (by omega),
    Nat.div_lt_iff_lt_mul (by decide)]
  have h : base * count * quality ≤ base * count * 9996 := Nat.mul_le_mul_left _ hq
  omega

/-- **BREAK (payout form of `full_quality_unreachable_break`).** A worker
registered at the runtime's initial reliability is paid strictly less than
`base × commitments` in EVERY epoch, for every commitment count, audit history,
round delta and alignment. -/
theorem initial_worker_never_full_base_break (base count p f M : Nat) (d a : Int)
    (verdicts : List Bool) (hno : base * count * 10000 ≤ u128Max) (hpos : 1 ≤ base * count) :
    uncappedReward base count
      (qualityBps p f (reliabilityAfter initialWorkerReliabilityBps verdicts) M d a) <
      base * count :=
  below_9996_pays_less_than_base base count _ hno
    (full_quality_unreachable_break p f M d a verdicts) hpos

theorem runtime_single_commitment_never_full (p f M : Nat) (d a : Int) (verdicts : List Bool) :
    uncappedReward baseRewardPerCommitment 1
      (qualityBps p f (reliabilityAfter initialWorkerReliabilityBps verdicts) M d a) ≤ 99 := by
  have hq := full_quality_unreachable_break p f M d a verdicts
  rw [runtime_single_commitment_payout _ (by omega)]
  omega

/-! ## 6. Rounding inside the factor -/

/-- The quality floor loses less than one bps:
`q·(audits·10000) ≤ passes·R·P < (q+1)·(audits·10000)`. -/
theorem quality_rounding (p f rel M : Nat) (d a : Int) :
    qualityBps p f rel M d a * ((1 + p + f) * 10000) ≤
      (1 + p) * reliabilityFactor rel * performanceNat M d a ∧
    (1 + p) * reliabilityFactor rel * performanceNat M d a <
      (qualityBps p f rel M d a + 1) * ((1 + p + f) * 10000) := by
  unfold qualityBps
  rw [performance_toNat]
  refine ⟨Nat.div_mul_le_self _ _, ?_⟩
  have h := Nat.lt_mul_div_succ ((1 + p) * reliabilityFactor rel * performanceNat M d a)
    (b := (1 + p + f) * 10000) (by omega)
  exact Nat.lt_of_lt_of_eq h (Nat.mul_comm _ _)

/-- The `/ 2` in the reliability factor loses at most half a bps (against the
worker). -/
theorem reliabilityFactor_rounding (rel : Nat) :
    2 * reliabilityFactor rel ≤ 10000 + min rel 10000 ∧
    10000 + min rel 10000 ≤ 2 * reliabilityFactor rel + 1 := by
  unfold reliabilityFactor; omega

/-- The penalty floor rounds in the WORKER'S favour: the floored penalty never
exceeds the exact one. -/
theorem penalty_rounding (M : Nat) (d a : Int) :
    penaltyNat M d a * (maxDelta M * 10000) ≤ absDelta M d * shortfallNat M d a * 6000 := by
  unfold penaltyNat
  exact Nat.div_mul_le_self _ _

/-- **T26 (where the residue goes).** Whatever is not paid — quality discounts,
floor residues, draws of excluded workers — is exactly the pool left after the
loop; that value is written back (chain/pallets/rewards/src/lib.rs:2226) and burned by
`burn_epoch_pool_residue` once the epoch is marked settled
(chain/pallets/rewards/src/lib.rs:1529-1545, 2233-2237). -/
theorem settle_residue (base pool : Nat) (l : List Entry) :
    (settle base pool l).2 = pool - totalPaid (settle base pool l).1 := by
  have := settle_conservation base pool l
  omega

/-! ## 7. Instantiations at the runtime constants

One `example` per headline theorem, showing its hypotheses are satisfiable at
`BaseRewardPerCommitment = 100`, `MaxLossDeltaMilli = 1000`. -/

example : 2500 ≤ performanceBps maxLossDeltaMilli 700 (-3000) ∧
    performanceBps maxLossDeltaMilli 700 (-3000) ≤ 10000 :=
  performance_range _ _ _

example : performanceBps maxLossDeltaMilli 0 (-10000) = 10000 := performance_neutral _ _

example : performanceBps maxLossDeltaMilli 1 9000 = 10000 :=
  (performance_full_iff _ _ _).mpr (by decide)

example : performanceBps maxLossDeltaMilli 800 5000 ≤ performanceBps maxLossDeltaMilli 300 5000 :=
  performance_antitone_useful_delta _ _ _ _ (by decide) (by decide)

example : performanceBps maxLossDeltaMilli (-800) 5000 ≤
    performanceBps maxLossDeltaMilli (-300) 5000 :=
  performance_antitone_harmful_delta _ _ _ _ (by decide) (by decide)

example : performanceBps maxLossDeltaMilli 500 2000 ≤ performanceBps maxLossDeltaMilli 500 9000 :=
  performance_monotone_alignment_useful _ _ _ _ (by decide) (by decide)

example : performanceBps maxLossDeltaMilli (-500) 9000 ≤
    performanceBps maxLossDeltaMilli (-500) 2000 :=
  performance_antitone_alignment_harmful _ _ _ _ (by decide) (by decide)

example : performanceBps maxLossDeltaMilli (-1) 10000 < 10000 :=
  harmful_aligned_discounted _ _ _ (by decide) (by decide) (by decide)

example : performanceBps maxLossDeltaMilli 1 8333 < 10000 :=
  useful_misaligned_discounted_runtime _ _ (by decide) (by decide)

example : qualityBps 3 1 9000 maxLossDeltaMilli 400 6000 ≤ bpsDenom := quality_le_10000 _ _ _ _ _ _

example : 1250 ≤ qualityBps 0 0 initialWorkerReliabilityBps maxLossDeltaMilli 1000 (-10000) :=
  quality_ge_1250_no_failures _ _ _ _ _

example : qualityBps 7 0 10000 maxLossDeltaMilli 0 10000 = 10000 :=
  (quality_full_iff _ _ _ _ _ _).mpr ⟨rfl, by decide, by decide⟩

example : qualityBps 0 2 8000 maxLossDeltaMilli 0 10000 ≤
    qualityBps 5 2 8000 maxLossDeltaMilli 0 10000 :=
  quality_monotone_passes _ _ _ _ _ _ _ (by decide)

example : reliabilityAfter initialWorkerReliabilityBps (List.replicate 200 true) ≤ 9993 :=
  reliability_never_exceeds_9993 _ _ (by decide)

example : reward baseRewardPerCommitment 4 9000 250 ≤ 250 := reward_le_pool _ _ _ _

example : uncappedReward baseRewardPerCommitment 4 9000 ≤ baseRewardPerCommitment * 4 :=
  uncappedReward_le_base_mul_count _ _ _ (by decide)

example : uncappedReward baseRewardPerCommitment 3 7812 * 10000 ≤
      baseRewardPerCommitment * 3 * 7812 ∧
    baseRewardPerCommitment * 3 * 7812 <
      (uncappedReward baseRewardPerCommitment 3 7812 + 1) * 10000 :=
  uncappedReward_rounding _ _ _ (runtime_no_saturation 3 (by decide)) (by decide)

example : totalPaid (settle baseRewardPerCommitment 150
    [⟨1, 1, 7812⟩, ⟨2, 1, 9996⟩, ⟨3, 2, 7500⟩]).1 ≤ 150 :=
  settle_no_unfunded_mint _ _ _

example : (settle baseRewardPerCommitment 400 [⟨1, 1, 7812⟩, ⟨2, 1, 9996⟩, ⟨3, 2, 7500⟩]).1 =
    [(1, 78), (2, 99), (3, 150)] :=
  (settle_funded _ _ _ (by decide)).1

example : payoutOf 2 (settle baseRewardPerCommitment 400 [⟨1, 1, 7812⟩, ⟨2, 1, 9996⟩]).1 =
    payoutOf 2 (settle baseRewardPerCommitment 400 [⟨2, 1, 9996⟩, ⟨1, 1, 7812⟩]).1 :=
  settle_funded_perm _ _ _ _ (List.Perm.swap _ _ _) (by decide) _

example : ([⟨1, 1, 7812⟩, ⟨2, 3, 9996⟩].map (entryUncapped baseRewardPerCommitment)).sum ≤ 400 :=
  full_draws_imply_funded _ _ _ (by decide) (by decide)

example : fundEpoch baseRewardPerCommitment (baseRewardPerCommitment * 100) 3 =
    (baseRewardPerCommitment * 3, 3) :=
  fundEpoch_of_multiple _ _ _ (by decide)

example : performanceBps maxLossDeltaMilli 1000 10000 ≤
    4 * performanceBps maxLossDeltaMilli 1000 (-10000) :=
  performance_gain_le_4 _ _ _ _ _

example : 4000 ≤ performanceBps maxLossDeltaMilli 1000 0 := free_rider_ge_4000 _ _

example : uncappedReward baseRewardPerCommitment 40
    (qualityBps 80 0 (reliabilityAfter initialWorkerReliabilityBps (List.replicate 80 true))
      maxLossDeltaMilli 0 10000) < baseRewardPerCommitment * 40 :=
  initial_worker_never_full_base_break _ _ _ _ _ _ _ _ (runtime_no_saturation 40 (by decide))
    (by decide)

example : ∀ p ∈ (settle baseRewardPerCommitment 150 [⟨1, 1, 7812⟩, ⟨2, 1, 7812⟩]).1,
    ∃ e ∈ [(⟨1, 1, 7812⟩ : Entry), ⟨2, 1, 7812⟩],
      p.1 = e.id ∧ p.2 ≤ entryUncapped baseRewardPerCommitment e :=
  settle_payout_le_uncapped _ _ _

example : qualityBps 3 1 9000 maxLossDeltaMilli 400 6000 * ((1 + 3 + 1) * 10000) ≤
      (1 + 3) * reliabilityFactor 9000 * performanceNat maxLossDeltaMilli 400 6000 ∧
    (1 + 3) * reliabilityFactor 9000 * performanceNat maxLossDeltaMilli 400 6000 <
      (qualityBps 3 1 9000 maxLossDeltaMilli 400 6000 + 1) * ((1 + 3 + 1) * 10000) :=
  quality_rounding _ _ _ _ _ _

example : (settle baseRewardPerCommitment 400 [⟨1, 1, 7812⟩, ⟨2, 1, 9996⟩]).2 =
    400 - totalPaid (settle baseRewardPerCommitment 400 [⟨1, 1, 7812⟩, ⟨2, 1, 9996⟩]).1 :=
  settle_residue _ _ _

example : qualityBps 0 0 10000 maxLossDeltaMilli 0 10000 ≤
    8 * qualityBps 0 0 0 maxLossDeltaMilli 1000 (-10000) :=
  quality_gain_le_8_no_failures _ _ _ _ _ _ _ _ _

example : uncappedReward baseRewardPerCommitment 2
      (qualityBps 0 0 5000 maxLossDeltaMilli (avgDelta maxLossDeltaMilli []) (avgAlignment [])) =
    uncappedReward baseRewardPerCommitment 2 (qualityBps 6 0 5000 maxLossDeltaMilli 0 10000) :=
  unaudited_paid_as_audited _ _ _ _ _

example : lowerMedian [-1000] = some (-1000) := single_report_is_median _

example : lowerMedian [1000, -1000] = some (min 1000 (-1000)) := two_reports_lower_wins _ _

example : qualityBps 12 0 5625 maxLossDeltaMilli 300 2000 =
    qualityBps 0 0 5625 maxLossDeltaMilli 300 2000 :=
  quality_independent_of_passes _ _ _ _ _

example : performanceBps maxLossDeltaMilli (avgDelta maxLossDeltaMilli [])
    (avgAlignment []) = 10000 :=
  no_signal_is_full_performance _

example : performanceBps maxLossDeltaMilli 1000 0 ≤ performanceBps maxLossDeltaMilli 0 0 :=
  performance_le_neutral _ _ _

example : penaltyNat maxLossDeltaMilli 1 8334 * (maxDelta maxLossDeltaMilli * 10000) ≤
    absDelta maxLossDeltaMilli 1 * shortfallNat maxLossDeltaMilli 1 8334 * 6000 :=
  penalty_rounding _ _ _

example : ∃ m, lowerMedian [200, 300, -1000] = some m ∧ min 200 300 ≤ m ∧ m ≤ max 200 300 :=
  one_of_three_within_other_two _ _ _

example : qualityBps 9 0 9993 maxLossDeltaMilli 0 10000 =
    reliabilityFactor 9993 * performanceNat maxLossDeltaMilli 0 10000 / 10000 :=
  quality_no_failures _ _ _ _ _

example : qualityBps 2 3 9000 maxLossDeltaMilli 0 10000 ≤
    qualityBps 2 1 9000 maxLossDeltaMilli 0 10000 :=
  quality_antitone_failures _ _ _ _ _ _ _ (by decide)

example : absDelta maxLossDeltaMilli 1000 * shortfallNat maxLossDeltaMilli 1000 (-10000) * 6000
      < 2 ^ 127 ∧ maxDelta maxLossDeltaMilli * 10000 < 2 ^ 127 :=
  no_overflow_i128 _ _ _ (by decide)

example : (1 + 4294967295) * reliabilityFactor 10000 * performanceNat maxLossDeltaMilli 0 0
      ≤ u128Max ∧ (1 + 4294967295 + 4294967295) * 10000 ≤ u128Max :=
  no_overflow_u128 _ _ _ _ _ _ (by decide) (by decide)

example : qualityBps 50 0 (reliabilityAfter initialWorkerReliabilityBps (List.replicate 50 true))
    maxLossDeltaMilli 0 10000 ≤ 9996 :=
  full_quality_unreachable_break _ _ _ _ _ _

example : uncappedReward baseRewardPerCommitment 1 7812 + uncappedReward baseRewardPerCommitment 1 7812
    ≤ uncappedReward baseRewardPerCommitment (1 + 1) 7812 :=
  uncappedReward_split_le _ _ _ _ (runtime_no_saturation (1 + 1) (by decide)) (by decide)

example : totalPaid (settle baseRewardPerCommitment 150 [⟨1, 1, 7812⟩, ⟨2, 1, 7812⟩]).1 +
    (settle baseRewardPerCommitment 150 [⟨1, 1, 7812⟩, ⟨2, 1, 7812⟩]).2 = 150 :=
  settle_conservation _ _ _

example : qualityBps 0 0 5000 maxLossDeltaMilli 1000 0 ≤
    4 * qualityBps 0 0 5000 maxLossDeltaMilli 1000 (-10000) + 3 :=
  quality_gain_le_4_fixed_reliability _ _ _ _ _ _ _ _

example : uncappedReward baseRewardPerCommitment 1
    (qualityBps 60 0 (reliabilityAfter initialWorkerReliabilityBps (List.replicate 60 true))
      maxLossDeltaMilli 0 10000) ≤ 99 :=
  runtime_single_commitment_never_full _ _ _ _ _ _

example : uncappedReward baseRewardPerCommitment 5 (qualityBps 0 0 10000 maxLossDeltaMilli 0 0) =
    baseRewardPerCommitment * 5 :=
  unaudited_full_reliability_collects_full_base _ _ _ _ _ (by decide)
    (runtime_no_saturation 5 (by decide))

/-!
## 8. What this model does NOT cover

* Which entries reach the payout loop: audit-failure / inconclusive / V2-round
  / overflow exclusions and `clean_task_contribution` (chain/pallets/rewards/src/lib.rs:2013-2118)
  are abstracted into "the list of eligible entries".
* How the committee-median loss delta and the leave-one-out alignment are
  PRODUCED (`round_loss_median` chain/pallets/aggregation/src/lib.rs:3636-3648,
  `epoch_round_loss_delta` :3621-3632, `alignment.rs`).  They are free signed
  inputs here, so the bounds above are worst-case over any manipulation of
  them.  Only the lower-median selection rule is modelled (`lowerMedian`), for
  one, two and three reports; roster membership, whether a paid worker can sit
  on the roster, the saturating SUM of shard medians inside one task and the
  per-shard averaging of alignment (chain/pallets/aggregation/src/lib.rs:2604-2628) are not.
* Batch composition: storage-iteration order, the caller-chosen
  `max_recipients` and the per-batch sort (chain/pallets/rewards/src/lib.rs:1945-1958, 2193).
  The model shows order matters under a short pool; it does not model which
  orders a caller can force.
* The currency layer: named reserves, the sovereign pot, pending/claimable
  maturity, reward slashing, the `draw_task_reward` fail-closed paths
  (chain/pallets/task-registry/src/lib.rs:2281-2291) and the actual burn.
* Late commitments re-opening an already settled epoch number, and the fact
  that `EpochRewardPool` is keyed by epoch number only (shared across tasks).
* Reputation updates (chain/pallets/rewards/src/lib.rs:2213-2216) and every slash.
* `score_multiplier` / `contribution_weights` (not used by live settlement).
-/

#print axioms performance_range
#print axioms performance_neutral
#print axioms performance_full_iff
#print axioms performance_antitone_useful_delta
#print axioms performance_antitone_harmful_delta
#print axioms performance_monotone_alignment_useful
#print axioms performance_antitone_alignment_harmful
#print axioms harmful_aligned_discounted
#print axioms useful_misaligned_discounted_runtime
#print axioms strict_monotonicity_break
#print axioms useful_poorly_aligned_undiscounted_break
#print axioms harmful_aligned_undiscounted_large_M_break
#print axioms signed_delta_monotonicity_break
#print axioms cross_task_cancellation_break
#print axioms free_rider_cancellation_break
#print axioms quality_le_10000
#print axioms quality_no_failures
#print axioms quality_ge_1250_no_failures
#print axioms quality_can_be_zero
#print axioms quality_full_iff
#print axioms quality_monotone_passes
#print axioms quality_antitone_failures
#print axioms no_overflow_i128
#print axioms no_overflow_u128
#print axioms reliability_never_exceeds_9993
#print axioms full_quality_unreachable_break
#print axioms reward_le_pool
#print axioms uncappedReward_le_base_mul_count
#print axioms uncappedReward_rounding
#print axioms uncappedReward_split_le
#print axioms settle_conservation
#print axioms settle_no_unfunded_mint
#print axioms settle_payout_le_uncapped
#print axioms settle_funded
#print axioms settle_funded_perm
#print axioms full_draws_imply_funded
#print axioms fundEpoch_of_multiple
#print axioms short_pool_reachable_break
#print axioms short_pool_order_dependence_break
#print axioms free_rider_ge_4000
#print axioms single_report_is_median
#print axioms two_reports_lower_wins
#print axioms one_of_three_within_other_two
#print axioms second_reporter_flips_factor_break
#print axioms performance_gain_le_4
#print axioms quality_gain_le_4_fixed_reliability
#print axioms quality_gain_le_8_no_failures
#print axioms unaudited_paid_as_audited
#print axioms unaudited_full_reliability_collects_full_base
#print axioms runtime_single_commitment_never_full
#print axioms below_9996_pays_less_than_base
#print axioms initial_worker_never_full_base_break
#print axioms fresh_worker_quality
#print axioms short_pool_last_settled_bears_shortfall
#print axioms penalty_rounding
#print axioms no_signal_is_full_performance
#print axioms quality_independent_of_passes
#print axioms performance_le_neutral
#print axioms performance_range_tight
#print axioms quality_min_attained
#print axioms reliability_fixed_point
#print axioms quality_rounding
#print axioms settle_residue

end FlchainFormal.Rewards
