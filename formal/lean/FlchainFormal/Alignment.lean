import FlchainFormal.Params

/-!
# Alignment score (S5) and robust outlier statistic (S6a)

Transcription of

* `chain/pallets/aggregation/src/alignment.rs` (`alignment_bps`, `coordinate_cap`)
* `chain/pallets/aggregation/src/robust.rs` (`excluded_participants`,
  `is_applicable`, `coord_budget`, `median_of`)

at commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469` (runtime spec 52), with
machine-checked statements about what a Byzantine or Sybil cohort can and
cannot do to them.

## Reading guide

* **Exact model.** `alignmentBps` and `excludedParticipants` reproduce the Rust
  integer semantics including `i128` saturation (`sat128`), truncating division
  (`Int.tdiv`), the `sorted[len / 2]` median and the `as u32` casts. Every Rust
  unit-test assertion of both files is re-checked against it in §3.
* **Unbounded model.** `alignmentIdeal` is the same definition with the
  saturation function replaced by `id`. Scaling, negation and permutation
  statements are proved for this model only, because `saturating_add` is not
  associative (`sat_add_not_associative`), so they are false for the exact model
  at the edge of the `i128` range. `alignment_exact_eq_ideal_of_bounded`
  proves the two models agree under an explicit magnitude bound.
* **Break theorems** (names prefixed `break_`) are concrete counterexamples
  to properties one might want. They are results about the functions, not
  about reachability on the deployed chain.

All `decide +kernel` proofs are checked by the Lean kernel alone, without the
compiler; the `#print axioms` lines that end the file confirm it.
-/

namespace FlchainFormal.Alignment

open FlchainFormal

/-! ## 0. Integer primitives -/

/-- `i128::MAX` = 2^127 − 1. -/
def i128Max : Int := 170141183460469231731687303715884105727

/-- `i128::MIN` = −2^127. -/
def i128Min : Int := -170141183460469231731687303715884105728

/-- Saturation to the `i128` range: the result of any Rust
`saturating_add / saturating_sub / saturating_mul / saturating_abs` is `sat128`
of the exact mathematical result. -/
def sat128 (x : Int) : Int :=
  if x < i128Min then i128Min else if i128Max < x then i128Max else x

/-- Mathematical absolute value, kept as an `if` so `omega` can see through it. -/
def absI (x : Int) : Int := if x < 0 then -x else x

/-- Rust `Ord::clamp(lo, hi)`: `if self < lo { lo } else if self > hi { hi } else { self }`.
Used at `alignment.rs:76` and `alignment.rs:97`. -/
def clampI (lo hi x : Int) : Int :=
  if x < lo then lo else if hi < x then hi else x

/-- Insertion into an ascending list. Together with `isort` this replaces Rust
`sort_unstable()` (`alignment.rs:88`, `alignment.rs:114`, `robust.rs:165`); the
elements are plain integers, so every correct ascending sort yields the same
list (`isort_eq_of_perm`) and stability is irrelevant. -/
def insertSorted (x : Int) : List Int → List Int
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insertSorted x ys

/-- Ascending insertion sort (structural, so the kernel can evaluate it). -/
def isort : List Int → List Int
  | [] => []
  | x :: xs => insertSorted x (isort xs)

/-- Element `len / 2` of the ascending sort, `0` on the empty list.

This is `median_of` (`robust.rs:161-167`, including its `is_empty → 0` branch),
`magnitudes[magnitudes.len() / 2]` (`alignment.rs:89`) and `all[all.len() / 2]`
(`alignment.rs:115`). For an odd length it is the median; for an even length it
is the UPPER of the two middle elements (`medianOf_even_is_upper`), although
the Rust docstring at `robust.rs:156` calls it the "lower median". -/
def medianOf (l : List Int) : Int := (isort l).getD (l.length / 2) 0

/-- `ALIGNMENT_SCALE: i32 = 10_000` (`alignment.rs:30`). -/
def alignmentScale : Int := 10000

/-- `AlignmentCapX100 = ConstU32<400>` (`chain/runtime/src/lib.rs:799`):
the per-coordinate clamp is 4× the cohort's median absolute opened value. -/
def alignmentCapX100 : Nat := 400

/-! ## 1. `alignment_bps`, parametrised by the saturation function -/

/-- Per-coordinate totals (`alignment.rs:54-59`):
`aggregate[coord] = aggregate[coord].saturating_add(value)`, folded over the
workers in cohort order. Values enter UNCLIPPED. -/
def aggregate (sat : Int → Int) (dim : Nat) (sk : List (List Int)) : List Int :=
  sk.foldl (fun agg s => List.zipWith (fun a v => sat (a + v)) agg s) (List.replicate dim 0)

/-- `coordinate_cap` (`alignment.rs:107-120`): the cohort-wide median of
`value.saturating_abs()` over ALL workers and coordinates (element `len / 2`),
times `cap_multiple_x100`, `saturating_div(100)` (truncating; operands are
non-negative so truncation is floor), floored at 1. -/
def coordinateCap (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) : Int :=
  max ((sat (medianOf (sk.flatten.map (fun v => sat (absI v))) * (capX100 : Int))).tdiv 100) 1

/-- The inner loop of `alignment_bps` for one worker (`alignment.rs:66-79`).

Arguments: clamp `cap`, running `total`, running `norm`, the aggregate, the
worker's sketch. Per coordinate: `loo = aggregate.saturating_sub(value)`
(leave-one-out, unclipped); a coordinate with `loo.signum() == 0` is skipped
ENTIRELY (`continue` at `alignment.rs:73` skips the norm as well as the total);
otherwise `clipped = value.clamp(-cap, cap)`,
`total += clipped * signum(loo)`, `norm += |clipped|`, all saturating. -/
def rawNormGo (sat : Int → Int) (cap : Int) : Int → Int → List Int → List Int → Int × Int
  | total, norm, a :: as, v :: vs =>
    if sat (a - v) = 0 then rawNormGo sat cap total norm as vs
    else
      rawNormGo sat cap
        (sat (total + sat (clampI (-cap) cap v * Int.sign (sat (a - v)))))
        (sat (norm + sat (absI (clampI (-cap) cap v))))
        as vs
  | total, norm, _, _ => (total, norm)

/-- The final normalisation of `alignment_bps` (`alignment.rs:94-97`):
`value.saturating_mul(10_000).saturating_div(scale.max(norm))` clamped to
`±10_000`. The division is Rust signed `/`, i.e. it TRUNCATES TOWARD ZERO
(`Int.tdiv`), so a negative quotient is rounded up toward zero. The divisor is
at least 1, so `saturating_div` never saturates. The trailing `as i32` is
lossless after the clamp. -/
def finalScore (sat : Int → Int) (scale raw norm : Int) : Int :=
  clampI (-alignmentScale) alignmentScale ((sat (raw * alignmentScale)).tdiv (max scale norm))

/-- The per-worker `(raw, norm)` pairs of a cohort (`alignment.rs:63-82`). -/
def rawNorms (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) : List (Int × Int) :=
  sk.map (rawNormGo sat (coordinateCap sat sk capX100) 0 0
    (aggregate sat (sk.headD []).length sk))

/-- The cohort magnitude floor (`alignment.rs:87-89`):
`magnitudes[magnitudes.len() / 2].max(1)` over the sorted clipped L1 norms. -/
def cohortScale (norms : List Int) : Int := max (medianOf norms) 1

/-- The guard at `alignment.rs:42-48`: the cohort is empty, or
`dim = sketches[0].len()` is zero, or some sketch has a different length. -/
def rejects (sk : List (List Int)) : Bool :=
  sk.isEmpty || (sk.headD []).length == 0 || sk.any (fun s => s.length != (sk.headD []).length)

/-- `alignment_bps` (`alignment.rs:41-100`) with saturation function `sat`.

Returns `[]` for an empty cohort, a zero-dimensional cohort or a ragged cohort
(`alignment.rs:42-48`). Otherwise one score per worker, in cohort order. -/
def alignmentWith (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) : List Int :=
  if rejects sk then []
  else
    (rawNorms sat sk capX100).map (fun p =>
      finalScore sat (cohortScale ((rawNorms sat sk capX100).map Prod.snd)) p.1 p.2)

/-- The exact model: `alignment_bps` with `i128` saturating arithmetic. -/
def alignmentBps (sk : List (List Int)) (capX100 : Nat) : List Int :=
  alignmentWith sat128 sk capX100

/-- The unbounded model: the same definition over mathematical integers. It
agrees with `alignmentBps` whenever no intermediate value leaves the `i128`
range (`alignment_exact_eq_ideal_of_bounded`). -/
def alignmentIdeal (sk : List (List Int)) (capX100 : Nat) : List Int :=
  alignmentWith id sk capX100

/-! ## 2. `excluded_participants` (exact model) -/

/-- `RobustParams` (`robust.rs:28-44`). Field widths in Rust: `tau_x100: u32`,
`coord_budget_bps: u16`, `mad_floor_bps: u16`, `min_cohort: u32`. -/
structure RobustParams where
  tauX100 : Nat
  coordBudgetBps : Nat
  madFloorBps : Nat
  minCohort : Nat

/-- The runtime's values (`chain/runtime/src/lib.rs:792-796`):
`OutlierTauX100 = 350`, `OutlierCoordBudgetBps = 2_000`,
`OutlierMadFloorBps = 100`, `MinRobustCohort = 5`. -/
def runtimeParams : RobustParams :=
  { tauX100 := 350, coordBudgetBps := 2000, madFloorBps := 100,
    minCohort := Params.minRobustCohort }

/-- A Rust `as u32` cast of a `usize`/`u64` (wraps modulo 2^32). -/
def u32Wrap (n : Nat) : Nat := n % 4294967296

/-- `is_applicable` (`robust.rs:138-144`):
`(len as u32) < min_cohort.max(1)` → false; otherwise the dimension is positive
and every sketch has it. -/
def isApplicable (sk : List (List Int)) (p : RobustParams) : Bool :=
  if u32Wrap sk.length < max p.minCohort 1 then false
  else decide (0 < (sk.headD []).length) && sk.all (fun s => s.length == (sk.headD []).length)

/-- `coord_budget` (`robust.rs:151-154`):
`((dim as u64).saturating_mul(bps) / 10_000) as u32`, floored at 1.
Unsigned division, so floor. -/
def coordBudget (dim budgetBps : Nat) : Nat :=
  max (u32Wrap (min (dim * budgetBps) 18446744073709551615 / 10000)) 1

/-- The effective MAD of one coordinate (`robust.rs:70-99`), from the column
of every worker's value at that coordinate.

* `median = median_of(column)` (`robust.rs:70`);
* `mad = median_of(|v − median|)` with saturating sub/abs (`robust.rs:74-78`);
* `median_abs = median_of(|v|)` (`robust.rs:80-84`);
* `floor = max(median_abs * mad_floor_bps / 10_000, 1)` if `median_abs > 0`,
  else `0` (`robust.rs:91-98`; truncating division of non-negatives = floor);
* `mad_eff = max(mad, floor)` (`robust.rs:99`). -/
def madEff (p : RobustParams) (column : List Int) : Int :=
  max (medianOf (column.map (fun v => sat128 (absI (sat128 (v - medianOf column))))))
    (if 0 < medianOf (column.map (fun v => sat128 (absI v))) then
      max ((sat128 (medianOf (column.map (fun v => sat128 (absI v)))
        * (p.madFloorBps : Int))).tdiv 10000) 1
    else 0)

/-- Whether a worker holding value `v` is an outlier at a coordinate with the
given column (`robust.rs:100-122`).

* if `mad_eff <= 0` nobody is charged (`robust.rs:100-105`);
* `threshold = mad_eff.checked_mul(tau_x100)`; on overflow nobody is charged
  (`robust.rs:108-113`; both factors are non-negative, so overflow means
  exceeding `i128::MAX`);
* the worker is an outlier iff `deviation.checked_mul(100)` does not overflow
  and is STRICTLY greater than `threshold` (`robust.rs:114-122`), where
  `deviation = |v − median|` with saturating sub/abs. -/
def coordVerdict (p : RobustParams) (column : List Int) (v : Int) : Bool :=
  if madEff p column ≤ 0 then false
  else if i128Max < madEff p column * (p.tauX100 : Int) then false
  else if i128Max < sat128 (absI (sat128 (v - medianOf column))) * 100 then false
  else decide (madEff p column * (p.tauX100 : Int)
    < sat128 (absI (sat128 (v - medianOf column))) * 100)

/-- One coordinate of the loop at `robust.rs:65-123`: the outlier verdict for
every worker, in cohort order. -/
def coordFlags (p : RobustParams) (column : List Int) : List Bool :=
  column.map (coordVerdict p column)

/-- `outlier_counts[index].saturating_add(1)` on a `u32` (`robust.rs:120`). -/
def bumpCounts (counts : List Nat) (flags : List Bool) : List Nat :=
  List.zipWith (fun n b => if b then min (n + 1) 4294967295 else n) counts flags

/-- The per-worker outlier counts after the coordinate loop (`robust.rs:61-123`). -/
def outlierCounts (sk : List (List Int)) (p : RobustParams) : List Nat :=
  (List.range (sk.headD []).length).foldl
    (fun counts c => bumpCounts counts (coordFlags p (sk.map (fun s => s.getD c 0))))
    (List.replicate sk.length 0)

/-- The final filter (`robust.rs:125-130`): indices whose count is STRICTLY
greater than the budget, as `index as u32`. -/
def flaggedFrom (budget : Nat) : Nat → List Nat → List Nat
  | _, [] => []
  | i, c :: cs =>
    if budget < c then u32Wrap i :: flaggedFrom budget (i + 1) cs
    else flaggedFrom budget (i + 1) cs

/-- `excluded_participants` (`robust.rs:54-131`): empty when not applicable,
otherwise the flagged indices in ascending order. -/
def excludedParticipants (sk : List (List Int)) (p : RobustParams) : List Nat :=
  if isApplicable sk p then
    flaggedFrom (coordBudget (sk.headD []).length p.coordBudgetBps) 0 (outlierCounts sk p)
  else []


/-! ## 3. Transcription checks against the Rust unit tests

Every theorem in this section evaluates the exact model on the vectors of a
Rust unit test at the pinned commit and proves that the model output satisfies
the assertion the test makes. Where the Rust test asserts an inequality, the
exact value shown is the MODEL's output, not a value pinned by Rust; only the
three tests marked "exact" pin an output. -/

/-- Five copies of an honest row: `(0..5).map(|_| row)` in the Rust tests. -/
def honest5 (row : List Int) : List (List Int) := List.replicate 5 row

/-- `amplitude_regression::scaling_mixed_direction_work_cannot_buy_perfect_alignment`
(`alignment.rs:257-269`), exact: `score(original) == 5_000`. -/
theorem rust_amplitude_original :
    (alignmentBps (honest5 [100, 100, 100, 100] ++ [[100, 100, 100, -100]]) 400)[5]? = some 5000 := by
  decide +kernel

/-- Same test, exact: `score(amplified) == 5_000`. -/
theorem rust_amplitude_amplified :
    (alignmentBps (honest5 [100, 100, 100, 100] ++ [[300, 300, 300, -300]]) 400)[5]? = some 5000 := by
  decide +kernel

/-- `a_zero_update_scores_zero` (`alignment.rs:154-160`), exact: `scores[5] == 0`. -/
theorem rust_zero_update :
    (alignmentBps (honest5 [100, 200, -150, 300] ++ [[0, 0, 0, 0]]) 400)[5]? = some 0 := by
  decide +kernel

/-- `a_ragged_or_empty_cohort_returns_nothing` (`alignment.rs:223-230`), exact. -/
theorem rust_ragged_or_empty :
    alignmentBps [] 400 = [] ∧ alignmentBps [[1, 2, 3], [1, 2]] 400 = [] := by
  decide +kernel

/-- `a_free_rider_scores_far_below_a_full_magnitude_worker`
(`alignment.rs:133-151`). The model gives honest = 10000, free-rider = 84,
which satisfies `honest > 5_000` and `free_rider * 10 < honest`. -/
theorem rust_free_rider :
    alignmentBps (honest5 [100, 200, -150, 300, -250, 180] ++ [[1, 2, -1, 3, -2, 1]]) 400
      = [10000, 10000, 10000, 10000, 10000, 84] ∧ (10000 : Int) > 5000 ∧ (84 : Int) * 10 < 10000 := by
  decide +kernel

/-- `a_poisoning_update_scores_negative` (`alignment.rs:163-173`). The model
gives −10000 for the poisoner and 10000 for worker 0, satisfying
`scores[5] < 0` and `scores[0] > 0`. -/
theorem rust_poisoning :
    alignmentBps (honest5 [100, 200, -150, 300] ++ [[-100, -200, 150, -300]]) 400
      = [10000, 10000, 10000, 10000, 10000, -10000] := by
  decide +kernel

/-- `scoring_is_leave_one_out_not_self_referential` (`alignment.rs:176-189`):
both workers score negative (the model gives −10000 each). -/
theorem rust_leave_one_out :
    alignmentBps [[100, 100, 100, 100], [-100, -100, -100, -100]] 400 = [-10000, -10000] := by
  decide +kernel

/-- `a_full_magnitude_aligned_worker_scores_about_full_marks`
(`alignment.rs:192-203`): every score is within 100 of 10000 (the model gives
exactly 10000). -/
theorem rust_full_magnitude :
    alignmentBps (List.replicate 6 [100, 200, -150, 300, -250]) 400
      = [10000, 10000, 10000, 10000, 10000, 10000] := by
  decide +kernel

/-- `one_enormous_coordinate_cannot_buy_the_score` (`alignment.rs:206-220`):
`scores[5] < scores[0]` (the model gives 8000 < 10000). -/
theorem rust_enormous_coordinate :
    alignmentBps (honest5 [100, 200, -150, 300, -250] ++ [[10000000, 0, 0, 0, 0]]) 400
      = [10000, 10000, 10000, 10000, 10000, 8000] := by
  decide +kernel

/-- `saturation_degrades_to_neutral_never_to_adversarial`
(`alignment.rs:233-250`): with every value `i128::MAX` all scores are `>= 0`
(the model gives 0: the saturated leave-one-out difference is zero). This is
the only test that exercises `sat128`. -/
theorem rust_saturation_neutral :
    alignmentBps (List.replicate 5 (List.replicate 4 i128Max)) 400 = [0, 0, 0, 0, 0] := by
  decide +kernel

/-- The `PARAMS` constant of the robust tests (`robust.rs:173-178`); equal to
the runtime values. -/
def testParams : RobustParams :=
  { tauX100 := 350, coordBudgetBps := 2000, madFloorBps := 100, minCohort := 5 }

theorem testParams_eq_runtimeParams : testParams = runtimeParams := rfl

/-- The honest cohort of the robust tests (`robust.rs:189-195`):
`rows[i][c] = 1_000 + c * 7 + i * 3` for `i < 8`, `c < 16`. -/
def honestGrid : List (List Int) :=
  (List.range 8).map (fun (i : Nat) => (List.range 16).map (fun (c : Nat) => 1000 + (c : Int) * 7 + (i : Int) * 3))

/-- `an_honest_cohort_excludes_nobody` (`robust.rs:185-197`), exact. -/
theorem rust_robust_honest : excludedParticipants honestGrid testParams = [] := by
  decide +kernel

/-- `a_coordinate_wise_outlier_is_flagged` (`robust.rs:200-212`), exact:
`rows[3][..14].fill(900_000)` flags exactly `[3]`. -/
theorem rust_robust_outlier :
    excludedParticipants
      (honestGrid.set 3 (List.replicate 14 900000 ++ (honestGrid.getD 3 []).drop 14)) testParams
      = [3] := by
  decide +kernel

/-- `an_outlier_within_the_coordinate_budget_is_not_flagged`
(`robust.rs:215-228`), exact: two huge coordinates out of 16 flag nobody. -/
theorem rust_robust_within_budget :
    excludedParticipants
      (honestGrid.set 5 ([900000, 900000] ++ (honestGrid.getD 5 []).drop 2)) testParams
      = [] := by
  decide +kernel

/-- `a_cohort_below_the_minimum_is_skipped_entirely` (`robust.rs:231-240`), exact. -/
theorem rust_robust_below_min :
    isApplicable [[1, 2, 3], [1000000, 2, 3]] testParams = false
      ∧ excludedParticipants [[1, 2, 3], [1000000, 2, 3]] testParams = [] := by
  decide +kernel

/-- `an_identical_cohort_flags_nobody_despite_zero_mad` (`robust.rs:243-255`),
exact, both halves. -/
theorem rust_robust_identical :
    excludedParticipants (List.replicate 6 (List.replicate 12 50)) testParams = []
      ∧ excludedParticipants
          ((List.replicate 6 (List.replicate 12 50)).set 2 (List.replicate 12 50000)) testParams
        = [2] := by
  decide +kernel

/-- `a_small_magnitude_floor_does_not_truncate_the_check_away`
(`robust.rs:258-267`), exact. -/
theorem rust_robust_small_floor :
    excludedParticipants
      ((List.replicate 6 (List.replicate 12 50)).set 4 (List.replicate 12 50000)) testParams
      = [4] := by
  decide +kernel

/-- `all_zero_coordinates_never_flag_anyone` (`robust.rs:270-273`), exact. -/
theorem rust_robust_all_zero :
    excludedParticipants (List.replicate 6 (List.replicate 8 0)) testParams = [] := by
  decide +kernel

/-- `ragged_vectors_are_not_scored` (`robust.rs:276-285`), exact. -/
theorem rust_robust_ragged :
    isApplicable [[1, 2, 3], [1, 2], [1, 2, 3], [1, 2, 3], [1, 2, 3]] testParams = false := by
  decide +kernel

/-- `extreme_values_resolve_toward_not_an_outlier` (`robust.rs:288-299`):
the result is `[]` or `[1]` (the model gives `[]`). Exercises `sat128` and both
`checked_mul` overflow branches. -/
theorem rust_robust_extreme :
    excludedParticipants
      ((List.replicate 6 (List.replicate 8 i128Max)).set 1 (List.replicate 8 i128Min)) testParams
      = [] := by
  decide +kernel

/-- `the_budget_is_never_zero` (`robust.rs:302-308`), exact. -/
theorem rust_robust_budget :
    coordBudget 4 1 = 1 ∧ coordBudget 0 5000 = 1 ∧ coordBudget 256 2000 = 51 := by
  decide +kernel

/-- None of the Rust tests pins the rounding of a NEGATIVE quotient. The model
truncates toward zero as Rust `/` does: −1/3 of full marks is −3333, where
floor division would give −3334. -/
theorem negative_quotient_truncates_toward_zero :
    finalScore sat128 3 (-1) 3 = -3333 ∧ (-1 * 10000 : Int) / 3 = -3334 := by
  decide +kernel

/-- None of the Rust tests pins the even-length median index. `sorted[len / 2]`
on four elements is the THIRD smallest, i.e. the upper median, contrary to the
"Lower median" wording of the docstring at `robust.rs:156`. -/
theorem medianOf_even_is_upper : medianOf [1, 2, 3, 4] = 3 ∧ medianOf [4, 1, 3, 2] = 3 := by
  decide +kernel

/-! ### Differential vectors

The vectors below are NOT Rust unit tests. Their expected outputs were
obtained by compiling `alignment.rs` and `robust.rs` of the pinned commit
standalone with `rustc 1.96.1` (only `sp_std` replaced by `std`) and printing
`alignment_bps(.., 400)` / `excluded_participants(.., PARAMS)`. They pin what
no repository test pins: negative non-integral quotients (truncation toward
zero), even cohort sizes (the `len / 2` index), a two-worker cohort, and mixed
signs. The same run reproduced every break instance of §8 and §9. -/

theorem diff_alignment_even_cohort :
    alignmentBps [[100, 200], [110, -190], [-300, 100], [50, 60]] 400
      = [-10000, -10000, -5000, 333] := by
  decide +kernel

theorem diff_alignment_mixed_six :
    alignmentBps [[7, -3, 11], [-5, 9, 2], [13, 1, -8], [-2, -6, 4], [3, 3, 3], [-9, 12, -1]] 400
      = [-1875, 3750, -9090, -2500, 5625, 909] := by
  decide +kernel

theorem diff_alignment_mixed_four :
    alignmentBps [[1, 1, 1, 1], [2, -2, 2, -2], [-7, 5, 3, 1], [40, -30, 20, -10]] 400
      = [0, 5000, -6250, -3333] := by
  decide +kernel

theorem diff_alignment_two_workers :
    alignmentBps [[1000, -1], [-3, 500]] 400 = [-10000, -5024] := by
  decide +kernel

theorem diff_robust_mixed_six :
    excludedParticipants
      [[7, -3, 11], [-5, 9, 2], [13, 1, -8], [-2, -6, 4], [3, 3, 3], [-9, 12, -1]] testParams
      = [] := by
  decide +kernel

theorem diff_robust_two_single_outliers :
    excludedParticipants
      [[10, 20], [11, 19], [12, 500], [9, 21], [-300, 22], [10, 20]] testParams = [] := by
  decide +kernel

theorem diff_robust_eight_by_five :
    excludedParticipants
      [[5, 5, 5, 5, 5], [6, 5, 4, 5, 6], [5, 60, 5, 70, 5], [4, 5, 6, 5, 4], [5, 5, 5, 5, 5],
       [7, 7, -90, 7, 7], [5, 6, 5, 6, 5], [6, 6, 6, 6, 6]] testParams = [2] := by
  decide +kernel

/-! ## 4. Sorting and median lemmas -/

theorem insertSorted_perm (x : Int) (l : List Int) : (insertSorted x l).Perm (x :: l) := by
  induction l with
  | nil => exact List.Perm.refl _
  | cons y ys ih =>
    unfold insertSorted
    split
    · exact List.Perm.refl _
    · exact (List.Perm.cons y ih).trans (List.Perm.swap x y ys)

theorem isort_perm (l : List Int) : (isort l).Perm l := by
  induction l with
  | nil => exact List.Perm.refl _
  | cons x xs ih => exact (insertSorted_perm x (isort xs)).trans (List.Perm.cons x ih)

theorem insertSorted_sorted (x : Int) (l : List Int) (h : l.Pairwise (· ≤ ·)) :
    (insertSorted x l).Pairwise (· ≤ ·) := by
  induction l with
  | nil => simp [insertSorted]
  | cons y ys ih =>
    rw [List.pairwise_cons] at h
    unfold insertSorted
    split
    · rename_i hxy
      rw [List.pairwise_cons]
      refine ⟨?_, List.pairwise_cons.mpr h⟩
      intro a ha
      rcases List.mem_cons.mp ha with rfl | ha
      · exact hxy
      · exact Int.le_trans hxy (h.1 a ha)
    · rename_i hxy
      rw [List.pairwise_cons]
      refine ⟨?_, ih h.2⟩
      intro a ha
      rcases List.mem_cons.mp ((insertSorted_perm x ys).mem_iff.mp ha) with rfl | ha
      · omega
      · exact h.1 a ha

theorem isort_sorted (l : List Int) : (isort l).Pairwise (· ≤ ·) := by
  induction l with
  | nil => simp [isort]
  | cons x xs ih => exact insertSorted_sorted x _ ih

/-- Any two orderings of the same multiset sort to the same list, so the model
does not depend on which ascending sort Rust's `sort_unstable` implements. -/
theorem isort_eq_of_perm {l₁ l₂ : List Int} (h : l₁.Perm l₂) : isort l₁ = isort l₂ :=
  List.Perm.eq_of_pairwise (le := (· ≤ ·)) (fun _ _ _ _ hab hba => Int.le_antisymm hab hba)
    (isort_sorted l₁) (isort_sorted l₂) ((isort_perm l₁).trans (h.trans (isort_perm l₂).symm))

/-- The median is a function of the multiset of values. -/
theorem medianOf_perm {l₁ l₂ : List Int} (h : l₁.Perm l₂) : medianOf l₁ = medianOf l₂ := by
  unfold medianOf
  rw [isort_eq_of_perm h, h.length_eq]

/-- The median of a nonempty list is one of its elements. -/
theorem medianOf_mem {l : List Int} (h : l ≠ []) : medianOf l ∈ l := by
  have hlen : (isort l).length = l.length := (isort_perm l).length_eq
  have hpos : 0 < l.length := List.length_pos_iff.mpr h
  have hi : l.length / 2 < (isort l).length := by omega
  unfold medianOf
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi]
  exact (isort_perm l).mem_iff.mp (List.getElem_mem hi)

/-! ### Who controls the median (item 3 iii)

`medianOf` is used three ways: the cohort norm floor (`alignment.rs:89`, one
value per worker), the coordinate cap (`alignment.rs:115`, one value per
worker per coordinate) and the per-coordinate median, MAD and magnitude of the
robust statistic (`robust.rs:70-84`, one value per worker). In each per-worker
use a coalition holding a strict majority of the cohort dictates the value. -/

/-- Unfold a fixed-length insertion sort into its comparison tree. -/
macro "sort_cases" : tactic =>
  `(tactic| (simp only [medianOf, isort, List.length_cons, List.length_nil];
             repeat' (first | split | simp only [insertSorted])))

/-- Cohort of 3: any 2 workers submitting the same value `t` set the median to
`t`, whatever the third submits and wherever they sit in the cohort. -/
theorem median3_two_colluders_control (t h : Int) :
    medianOf [t, t, h] = t ∧ medianOf [t, h, t] = t ∧ medianOf [h, t, t] = t := by
  refine ⟨?_, ?_, ?_⟩ <;> sort_cases <;> simp <;> omega

/-- Cohort of 3: a single worker cannot move the median outside the range of
the other two values. With `median3_two_colluders_control`, the minimum
controlling coalition for a cohort of 3 is exactly 2. -/
theorem median3_one_worker_bounded (x h₁ h₂ : Int) :
    min h₁ h₂ ≤ medianOf [x, h₁, h₂] ∧ medianOf [x, h₁, h₂] ≤ max h₁ h₂ := by
  sort_cases <;> simp <;> omega

/-- Cohort of 5: any 3 workers submitting the same value `t` set the median to
`t` (three representative placements). -/
theorem median5_three_colluders_control (t h₁ h₂ : Int) :
    medianOf [t, t, t, h₁, h₂] = t ∧ medianOf [h₁, t, t, h₂, t] = t
      ∧ medianOf [h₁, h₂, t, t, t] = t := by
  refine ⟨?_, ?_, ?_⟩ <;> sort_cases <;> simp <;> omega

/-- Cohort of 5: two workers cannot move the median outside the range of the
other three values. With `median5_three_colluders_control`, the minimum
controlling coalition for a cohort of 5 is exactly 3. -/
theorem median5_two_workers_bounded (x y h₁ h₂ h₃ : Int) :
    min h₁ (min h₂ h₃) ≤ medianOf [x, y, h₁, h₂, h₃]
      ∧ medianOf [x, y, h₁, h₂, h₃] ≤ max h₁ (max h₂ h₃) := by
  sort_cases <;> simp <;> omega

/-- Cohort of 4 (an even size): because index `len / 2` is the UPPER median,
exactly half the cohort can push the median up to any value above the other
two. Half a cohort does not control it downward (`median4_two_workers_not_downward`). -/
theorem median4_two_workers_control_upward (t h₁ h₂ : Int) (h1 : h₁ ≤ t) (h2 : h₂ ≤ t) :
    medianOf [t, t, h₁, h₂] = t ∧ medianOf [h₁, t, h₂, t] = t := by
  refine ⟨?_, ?_⟩ <;> sort_cases <;> simp <;> omega

/-- The downward direction of the previous statement fails: two workers at
`0` in a cohort of four whose other members sit at `10` leave the median at `10`. -/
theorem median4_two_workers_not_downward : medianOf [0, 0, 10, 10] = 10 := by decide

/-! ## 5. General properties that hold for the exact model -/

theorem clampI_range (lo hi x : Int) (h : lo ≤ hi) :
    lo ≤ clampI lo hi x ∧ clampI lo hi x ≤ hi := by
  unfold clampI
  split
  · omega
  · split <;> omega

theorem clampI_mono (lo hi a b : Int) (h : lo ≤ hi) (hab : a ≤ b) :
    clampI lo hi a ≤ clampI lo hi b := by
  unfold clampI
  repeat' split
  all_goals omega

/-- The final normalisation always lands in `[-10000, 10000]`, for every
saturation function and every input, including a zero or negative divisor. -/
theorem finalScore_range (sat : Int → Int) (scale raw norm : Int) :
    -10000 ≤ finalScore sat scale raw norm ∧ finalScore sat scale raw norm ≤ 10000 := by
  unfold finalScore alignmentScale
  exact clampI_range _ _ _ (by decide)

/-- Range for any saturation function. -/
theorem alignmentWith_range (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) (s : Int)
    (hs : s ∈ alignmentWith sat sk capX100) : -10000 ≤ s ∧ s ≤ 10000 := by
  unfold alignmentWith at hs
  split at hs
  · simp at hs
  · obtain ⟨p, _, rfl⟩ := List.mem_map.mp hs
    exact finalScore_range _ _ _ _

/-- **Item 1 (range).** Every output of the exact `alignment_bps` model lies in
`[-10000, 10000]`, for arbitrary input: any cohort size, any dimension, ragged
or not, any cap multiple, any `i128` (indeed any integer) values. -/
theorem alignmentBps_range (sk : List (List Int)) (capX100 : Nat) (s : Int)
    (hs : s ∈ alignmentBps sk capX100) : -10000 ≤ s ∧ s ≤ 10000 :=
  alignmentWith_range sat128 sk capX100 s hs

/-- The score a sketch `v` receives inside cohort `sk`: the body of the final
`map` of `alignment_bps`, as a function of the sketch alone. -/
def workerScore (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) (v : List Int) : Int :=
  finalScore sat (cohortScale ((rawNorms sat sk capX100).map Prod.snd))
    (rawNormGo sat (coordinateCap sat sk capX100) 0 0 (aggregate sat (sk.headD []).length sk) v).1
    (rawNormGo sat (coordinateCap sat sk capX100) 0 0 (aggregate sat (sk.headD []).length sk) v).2

/-- A cohort that `alignment_bps` scores: nonempty, positive common dimension. -/
def Uniform (d : Nat) (sk : List (List Int)) : Prop :=
  sk ≠ [] ∧ 0 < d ∧ ∀ s ∈ sk, s.length = d

theorem headD_length_of_uniform {d : Nat} {sk : List (List Int)} (h : Uniform d sk) :
    (sk.headD []).length = d := by
  obtain ⟨hne, _, hall⟩ := h
  cases sk with
  | nil => exact absurd rfl hne
  | cons s rest => exact hall s List.mem_cons_self

theorem rejects_eq_false_of_uniform {d : Nat} {sk : List (List Int)} (h : Uniform d sk) :
    rejects sk = false := by
  have hd := headD_length_of_uniform h
  obtain ⟨hne, hpos, hall⟩ := h
  unfold rejects
  rw [hd]
  have h1 : sk.isEmpty = false := by cases sk with
    | nil => exact absurd rfl hne
    | cons _ _ => rfl
  have h2 : (d == 0) = false := by simp; omega
  have h3 : sk.any (fun s => s.length != d) = false := by
    rw [List.any_eq_false]
    intro s hs
    simp [hall s hs]
  simp [h1, h2, h3]

theorem uniform_of_rejects_eq_false {sk : List (List Int)} (h : rejects sk = false) :
    Uniform (sk.headD []).length sk := by
  unfold rejects at h
  simp only [Bool.or_eq_false_iff] at h
  obtain ⟨⟨h1, h2⟩, h3⟩ := h
  refine ⟨?_, ?_, ?_⟩
  · intro hnil
    rw [hnil] at h1
    simp at h1
  · simp only [beq_eq_false_iff_ne, ne_eq] at h2
    omega
  · intro s hs
    rw [List.any_eq_false] at h3
    have := h3 s hs
    simpa using this

/-- On a scored cohort the output is the per-sketch score mapped over the
cohort, in cohort order. -/
theorem alignmentWith_eq_map (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat)
    (h : rejects sk = false) :
    alignmentWith sat sk capX100 = sk.map (workerScore sat sk capX100) := by
  rw [alignmentWith, h]
  refine List.map_map.trans ?_
  rfl

/-- On a rejected cohort the output is empty (`alignment.rs:42-48`). -/
theorem alignmentWith_eq_nil (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat)
    (h : rejects sk = true) : alignmentWith sat sk capX100 = [] := by
  rw [alignmentWith, h]
  rfl

/-- Every score in the output is the `workerScore` of the sketch at the same
index, and the cohort was a scored one. -/
theorem alignmentWith_getElem? (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat)
    (i : Nat) (s : Int) (hs : (alignmentWith sat sk capX100)[i]? = some s) :
    rejects sk = false ∧ ∃ v, sk[i]? = some v ∧ s = workerScore sat sk capX100 v := by
  cases hr : rejects sk with
  | true =>
    rw [alignmentWith_eq_nil sat sk capX100 hr] at hs
    simp at hs
  | false =>
    rw [alignmentWith_eq_map sat sk capX100 hr, List.getElem?_map] at hs
    cases hv : sk[i]? with
    | none => rw [hv] at hs; simp at hs
    | some v =>
      rw [hv] at hs
      refine ⟨rfl, v, rfl, ?_⟩
      simpa using hs.symm

/-- **Item 5 (determinism / anonymity).** The score depends on the worker only
through its sketch: two workers of one cohort that open identical sketches get
identical scores. In particular a worker that re-submits a peer's opened
values is indistinguishable from that peer (`break_copy_scores_like_original`). -/
theorem alignmentBps_equal_sketch_equal_score (sk : List (List Int)) (capX100 : Nat)
    (i j : Nat) (v : List Int) (hi : sk[i]? = some v) (hj : sk[j]? = some v) :
    (alignmentBps sk capX100)[i]? = (alignmentBps sk capX100)[j]? := by
  unfold alignmentBps
  cases hr : rejects sk with
  | true => rw [alignmentWith_eq_nil sat128 sk capX100 hr]; simp
  | false =>
    rw [alignmentWith_eq_map sat128 sk capX100 hr, List.getElem?_map, List.getElem?_map, hi, hj]

theorem coordinateCap_pos (sat : Int → Int) (sk : List (List Int)) (capX100 : Nat) :
    1 ≤ coordinateCap sat sk capX100 := by
  unfold coordinateCap
  exact Int.le_max_right _ _

theorem cohortScale_pos (norms : List Int) : 1 ≤ cohortScale norms := by
  unfold cohortScale
  exact Int.le_max_right _ _

theorem rawNormGo_zero (sat : Int → Int) (h0 : sat 0 = 0) (cap : Int) (hcap : 0 ≤ cap) :
    ∀ (agg z : List Int), (∀ x ∈ z, x = 0) → rawNormGo sat cap 0 0 agg z = (0, 0) := by
  intro agg
  induction agg with
  | nil => intro z _; cases z <;> rfl
  | cons a as ih =>
    intro z hz
    cases z with
    | nil => rfl
    | cons x xs =>
      have hx : x = 0 := hz x List.mem_cons_self
      have hxs : ∀ y ∈ xs, y = 0 := fun y hy => hz y (List.mem_cons_of_mem _ hy)
      subst hx
      have hc : clampI (-cap) cap 0 = 0 := by
        unfold clampI
        split
        · omega
        · split <;> omega
      unfold rawNormGo
      split
      · exact ih xs hxs
      · rw [hc]
        have ha : absI 0 = 0 := by decide
        simp only [Int.zero_mul, Int.add_zero, ha, h0]
        exact ih xs hxs

theorem finalScore_zero (sat : Int → Int) (h0 : sat 0 = 0) (scale norm : Int) :
    finalScore sat scale 0 norm = 0 := by
  unfold finalScore
  rw [Int.zero_mul, h0, Int.zero_tdiv]
  decide

/-- **Item 5 (zero update).** In the exact model a worker whose opened sketch
is all zeros scores exactly 0, in any cohort. (So doing nothing is priced as
neutral, never as negative; whether "neutral" is cheap enough is a question
for the reward formula, not this function.) -/
theorem alignmentBps_zero_update (sk : List (List Int)) (capX100 : Nat) (i : Nat) (z : List Int)
    (hz : sk[i]? = some z) (hzero : ∀ x ∈ z, x = 0) (s : Int)
    (hs : (alignmentBps sk capX100)[i]? = some s) : s = 0 := by
  obtain ⟨_, v, hv, rfl⟩ := alignmentWith_getElem? sat128 sk capX100 i s hs
  rw [hz] at hv
  cases hv
  unfold workerScore
  rw [rawNormGo_zero sat128 (by decide) _
    (by have := coordinateCap_pos sat128 sk capX100; omega) _ z hzero]
  exact finalScore_zero sat128 (by decide) _ _


/-! ## 6. Amplification (item 2), proved for the unbounded model

Everything in this section is about `alignmentIdeal` / `sat = id`. The
statements quantify the clamp and the cohort floor independently BEFORE and
AFTER scaling, because scaling one's own sketch moves the pooled coordinate
cap, the cohort norm floor and the other workers' leave-one-out signs; a
"fixed cohort" statement at pipeline level would be the wrong shape. -/

/-- One step of the per-worker loop in the unbounded model. -/
theorem rawNormGo_id_cons (cap t n a v : Int) (as vs : List Int) :
    rawNormGo id cap t n (a :: as) (v :: vs)
      = if a - v = 0 then rawNormGo id cap t n as vs
        else rawNormGo id cap (t + clampI (-cap) cap v * Int.sign (a - v))
          (n + absI (clampI (-cap) cap v)) as vs := rfl

theorem rawNormGo_id_cons_ne (cap t n a v : Int) (as vs : List Int) (h : a - v ≠ 0) :
    rawNormGo id cap t n (a :: as) (v :: vs)
      = rawNormGo id cap (t + clampI (-cap) cap v * Int.sign (a - v))
          (n + absI (clampI (-cap) cap v)) as vs := by
  rw [rawNormGo_id_cons]
  split
  · contradiction
  · rfl

theorem absI_cases (x : Int) : (x < 0 ∧ absI x = -x) ∨ (0 ≤ x ∧ absI x = x) := by
  unfold absI
  split
  · exact Or.inl ⟨by omega, rfl⟩
  · exact Or.inr ⟨by omega, rfl⟩

/-- The worker opposes the leave-one-out consensus at some counted coordinate:
the coordinate has a nonzero leave-one-out sum `a − v`, the worker's own value
`v` is nonzero, and the two have opposite signs. -/
def HasOpposed : List Int → List Int → Prop
  | a :: as, v :: vs => (0 < a - v ∧ v < 0) ∨ (a - v < 0 ∧ 0 < v) ∨ HasOpposed as vs
  | _, _ => False

/-- Index form of `HasOpposed`, for readability. -/
theorem hasOpposed_of_index : ∀ (agg v : List Int) (k : Nat) (a x : Int),
    agg[k]? = some a → v[k]? = some x → ((0 < a - x ∧ x < 0) ∨ (a - x < 0 ∧ 0 < x)) →
    HasOpposed agg v := by
  intro agg
  induction agg with
  | nil => intro v k a x ha; simp at ha
  | cons a' as ih =>
    intro v k a x ha hx h
    cases v with
    | nil => simp at hx
    | cons x' xs =>
      cases k with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at ha hx
        subst ha
        subst hx
        rcases h with h | h
        · exact Or.inl h
        · exact Or.inr (Or.inl h)
      | succ k =>
        simp only [List.getElem?_cons_succ] at ha hx
        exact Or.inr (Or.inr (ih xs k a x ha hx h))

/-- `|Δraw| ≤ Δnorm`: signed agreement never exceeds the clipped L1 norm. -/
theorem rawNormGo_id_bounds (cap : Int) : ∀ (agg v : List Int) (t n : Int),
    (rawNormGo id cap t n agg v).1 - t ≤ (rawNormGo id cap t n agg v).2 - n
      ∧ -((rawNormGo id cap t n agg v).2 - n) ≤ (rawNormGo id cap t n agg v).1 - t := by
  intro agg
  induction agg with
  | nil => intro v t n; cases v <;> simp [rawNormGo]
  | cons a as ih =>
    intro v t n
    cases v with
    | nil => simp [rawNormGo]
    | cons x xs =>
      rw [rawNormGo_id_cons]
      split
      · exact ih xs t n
      · rename_i hne
        have h := ih xs (t + clampI (-cap) cap x * Int.sign (a - x)) (n + absI (clampI (-cap) cap x))
        have habs := absI_cases (clampI (-cap) cap x)
        rcases Int.lt_or_gt_of_ne hne with hlt | hgt
        · rw [Int.sign_eq_neg_one_of_neg hlt] at h ⊢
          omega
        · rw [Int.sign_eq_one_of_pos hgt] at h ⊢
          omega

/-- With an opposed counted coordinate the signed agreement falls short of the
norm by at least 2: `Δraw + 2 ≤ Δnorm`. Needs only `cap ≥ 1`, which
`coordinate_cap` guarantees (`alignment.rs:119`). -/
theorem rawNormGo_id_opposed (cap : Int) (hcap : 1 ≤ cap) : ∀ (agg v : List Int) (t n : Int),
    HasOpposed agg v →
    (rawNormGo id cap t n agg v).1 - t + 2 ≤ (rawNormGo id cap t n agg v).2 - n := by
  intro agg
  induction agg with
  | nil => intro v t n h; cases v <;> exact absurd h id
  | cons a as ih =>
    intro v t n h
    cases v with
    | nil => exact absurd h id
    | cons x xs =>
      have habs := absI_cases (clampI (-cap) cap x)
      rcases h with ⟨hpos, hx⟩ | ⟨hneg, hx⟩ | hrest
      · rw [rawNormGo_id_cons_ne _ _ _ _ _ _ _ (by omega), Int.sign_eq_one_of_pos hpos]
        have hb := rawNormGo_id_bounds cap as xs (t + clampI (-cap) cap x * 1)
          (n + absI (clampI (-cap) cap x))
        have hc : clampI (-cap) cap x ≤ -1 := by
          unfold clampI
          split
          · omega
          · split <;> omega
        omega
      · rw [rawNormGo_id_cons_ne _ _ _ _ _ _ _ (by omega), Int.sign_eq_neg_one_of_neg hneg]
        have hb := rawNormGo_id_bounds cap as xs (t + clampI (-cap) cap x * -1)
          (n + absI (clampI (-cap) cap x))
        have hc : 1 ≤ clampI (-cap) cap x := by
          unfold clampI
          split
          · omega
          · split <;> omega
        omega
      · rw [rawNormGo_id_cons]
        split
        · exact ih xs t n hrest
        · rename_i hne
          have h := ih xs (t + clampI (-cap) cap x * Int.sign (a - x))
            (n + absI (clampI (-cap) cap x)) hrest
          have habs := absI_cases (clampI (-cap) cap x)
          rcases Int.lt_or_gt_of_ne hne with hlt | hgt
          · rw [Int.sign_eq_neg_one_of_neg hlt] at h ⊢
            omega
          · rw [Int.sign_eq_one_of_pos hgt] at h ⊢
            omega

/-- Scalar kernel: if the signed agreement is strictly below the norm, the
score is at most 9999 whatever the cohort floor is. -/
theorem finalScore_lt_full (scale raw norm : Int) (hs : 1 ≤ scale) (h : raw < norm) :
    finalScore id scale raw norm ≤ 9999 := by
  have hD1 : scale ≤ max scale norm := Int.le_max_left _ _
  have hD2 : norm ≤ max scale norm := Int.le_max_right _ _
  have hq : (raw * 10000).tdiv (max scale norm) ≤ 9999 := by
    by_cases hneg : raw < 0
    · have := Int.tdiv_le_tdiv (a := raw * 10000) (b := 0) (c := max scale norm) (by omega) (by omega)
      rw [Int.zero_tdiv] at this
      omega
    · rw [Int.tdiv_eq_ediv_of_nonneg (by omega)]
      have := Int.ediv_lt_of_lt_mul (a := raw * 10000) (b := 10000) (c := max scale norm)
        (by omega) (by omega)
      omega
  unfold finalScore alignmentScale clampI
  simp only [id]
  split
  · omega
  · split <;> omega

/-- **Item 2, per-worker kernel.** In the unbounded model, a sketch that
opposes the leave-one-out consensus at any counted coordinate scores at most
9999, for EVERY clamp `cap ≥ 1` and EVERY cohort floor `scale ≥ 1`. -/
theorem mixed_direction_never_full_marks (cap scale : Int) (hcap : 1 ≤ cap) (hs : 1 ≤ scale)
    (agg v : List Int) (h : HasOpposed agg v) :
    finalScore id scale (rawNormGo id cap 0 0 agg v).1 (rawNormGo id cap 0 0 agg v).2 ≤ 9999 := by
  have := rawNormGo_id_opposed cap hcap agg v 0 0 h
  exact finalScore_lt_full _ _ _ hs (by omega)

/-- The worker's sketch multiplied by `c`. -/
def scaleVec (c : Int) (v : List Int) : List Int := v.map (fun x => c * x)

/-- The cohort aggregate after one worker's sketch `v` is replaced by `c · v`
(unbounded model; justified by `aggregate_id_set`). -/
def shiftAgg (c : Int) (agg v : List Int) : List Int :=
  List.zipWith (fun a d => a + d) agg (v.map (fun x => (c - 1) * x))

theorem shiftAgg_cons (c a x : Int) (as xs : List Int) :
    shiftAgg c (a :: as) (x :: xs) = (a + (c - 1) * x) :: shiftAgg c as xs := rfl

theorem scaleVec_cons (c x : Int) (xs : List Int) :
    scaleVec c (x :: xs) = (c * x) :: scaleVec c xs := rfl

theorem loo_unchanged (c a x : Int) : a + (c - 1) * x - c * x = a - x := by
  rw [Int.sub_mul, Int.one_mul]
  omega

/-- Scaling by `c > 0` preserves the opposition pattern: the leave-one-out sum
is unchanged and the worker's own sign is unchanged. -/
theorem hasOpposed_scale (c : Int) (hc : 0 < c) : ∀ (agg v : List Int),
    HasOpposed agg v → HasOpposed (shiftAgg c agg v) (scaleVec c v) := by
  intro agg
  induction agg with
  | nil => intro v h; cases v <;> exact absurd h id
  | cons a as ih =>
    intro v h
    cases v with
    | nil => exact absurd h id
    | cons x xs =>
      rw [shiftAgg_cons, scaleVec_cons]
      show (0 < a + (c - 1) * x - c * x ∧ c * x < 0) ∨ (a + (c - 1) * x - c * x < 0 ∧ 0 < c * x)
        ∨ HasOpposed (shiftAgg c as xs) (scaleVec c xs)
      rw [loo_unchanged]
      rcases h with ⟨h1, h2⟩ | ⟨h1, h2⟩ | h
      · exact Or.inl ⟨h1, Int.mul_neg_of_pos_of_neg hc h2⟩
      · exact Or.inr (Or.inl ⟨h1, Int.mul_pos hc h2⟩)
      · exact Or.inr (Or.inr (ih xs h))

/-- Scalar kernel, invariance: once the worker's own norm is at or above the
cohort floor both before and after, multiplying `raw` and `norm` by the same
`c > 0` leaves the score EXACTLY unchanged (truncation included). -/
theorem finalScore_scale_invariant (c scale scale' raw norm : Int) (hc : 0 < c)
    (h1 : scale ≤ norm) (h2 : scale' ≤ c * norm) :
    finalScore id scale' (c * raw) (c * norm) = finalScore id scale raw norm := by
  unfold finalScore
  rw [Int.max_eq_right h1, Int.max_eq_right h2]
  simp only [id]
  rw [Int.mul_assoc, Int.mul_tdiv_mul_of_pos _ _ hc]

/-- Scalar kernel, below the floor: while the worker's norm stays at or below
a fixed cohort floor, scaling an aligned (`raw ≥ 0`) update up by `c ≥ 1`
never lowers the score. This is the intended tiny-update discount seen from
the other side: below the floor, magnitude buys score. -/
theorem finalScore_below_floor_mono (c scale raw norm : Int) (hc : 1 ≤ c) (hs : 1 ≤ scale)
    (hr : 0 ≤ raw) (h1 : norm ≤ scale) (h2 : c * norm ≤ scale) :
    finalScore id scale raw norm ≤ finalScore id scale (c * raw) (c * norm) := by
  unfold finalScore alignmentScale
  rw [Int.max_eq_left h1, Int.max_eq_left h2]
  simp only [id]
  apply clampI_mono _ _ _ _ (by decide)
  apply Int.tdiv_le_tdiv (by omega)
  have := Int.mul_le_mul_of_nonneg_right hc hr
  rw [Int.one_mul] at this
  omega

theorem absI_mul_pos (c x : Int) (hc : 0 < c) : absI (c * x) = c * absI x := by
  by_cases hx : x < 0
  · have h1 := Int.mul_neg_of_pos_of_neg hc hx
    rcases absI_cases x with ⟨_, e1⟩ | ⟨_, _⟩
    · rcases absI_cases (c * x) with ⟨_, e2⟩ | ⟨_, _⟩
      · rw [e1, e2, Int.mul_neg]
      · omega
    · omega
  · have h1 := Int.mul_nonneg (Int.le_of_lt hc) (Int.not_lt.mp hx)
    rcases absI_cases x with ⟨_, _⟩ | ⟨_, e1⟩
    · omega
    · rcases absI_cases (c * x) with ⟨_, _⟩ | ⟨_, e2⟩
      · omega
      · rw [e1, e2]

theorem clampI_id_of_within (cap x : Int) (h : -cap ≤ x ∧ x ≤ cap) : clampI (-cap) cap x = x := by
  unfold clampI
  split
  · omega
  · split <;> omega

/-- List level, linearity: when no coordinate is clipped before (`cap`) or
after (`cap'`), scaling the sketch by `c > 0` multiplies both the signed
agreement and the norm by exactly `c`. -/
theorem rawNormGo_id_scale (c cap cap' : Int) (hc : 0 < c) : ∀ (agg v : List Int) (t n : Int),
    (∀ x ∈ v, -cap ≤ x ∧ x ≤ cap) → (∀ x ∈ v, -cap' ≤ c * x ∧ c * x ≤ cap') →
    rawNormGo id cap' (c * t) (c * n) (shiftAgg c agg v) (scaleVec c v)
      = (c * (rawNormGo id cap t n agg v).1, c * (rawNormGo id cap t n agg v).2) := by
  intro agg
  induction agg with
  | nil => intro v t n _ _; cases v <;> rfl
  | cons a as ih =>
    intro v t n hin hin'
    cases v with
    | nil => rfl
    | cons x xs =>
      have hx := hin x List.mem_cons_self
      have hx' := hin' x List.mem_cons_self
      have hxs : ∀ y ∈ xs, -cap ≤ y ∧ y ≤ cap := fun y hy => hin y (List.mem_cons_of_mem _ hy)
      have hxs' : ∀ y ∈ xs, -cap' ≤ c * y ∧ c * y ≤ cap' :=
        fun y hy => hin' y (List.mem_cons_of_mem _ hy)
      rw [shiftAgg_cons, scaleVec_cons, rawNormGo_id_cons, rawNormGo_id_cons, loo_unchanged,
        clampI_id_of_within cap x hx, clampI_id_of_within cap' (c * x) hx', absI_mul_pos c x hc]
      split
      · exact ih xs t n hxs hxs'
      · rw [Int.mul_assoc, ← Int.mul_add, ← Int.mul_add]
        exact ih xs _ _ hxs hxs'

/-- **Item 2, invariance.** In the unbounded model, if no coordinate of the
worker's sketch is clipped before or after, and the worker's own norm is at or
above the cohort floor before and after, then multiplying the sketch by any
`c > 0` leaves its score exactly unchanged. Uniform amplification of an
already full-magnitude update buys nothing (and costs nothing). -/
theorem amplification_invariant_unclipped_above_floor (c cap cap' scale scale' : Int)
    (agg v : List Int) (hc : 0 < c)
    (hin : ∀ x ∈ v, -cap ≤ x ∧ x ≤ cap) (hin' : ∀ x ∈ v, -cap' ≤ c * x ∧ c * x ≤ cap')
    (hfloor : scale ≤ (rawNormGo id cap 0 0 agg v).2)
    (hfloor' : scale' ≤ c * (rawNormGo id cap 0 0 agg v).2) :
    finalScore id scale' (rawNormGo id cap' 0 0 (shiftAgg c agg v) (scaleVec c v)).1
        (rawNormGo id cap' 0 0 (shiftAgg c agg v) (scaleVec c v)).2
      = finalScore id scale (rawNormGo id cap 0 0 agg v).1 (rawNormGo id cap 0 0 agg v).2 := by
  have h := rawNormGo_id_scale c cap cap' hc agg v 0 0 hin hin'
  rw [Int.mul_zero] at h
  rw [h]
  exact finalScore_scale_invariant c scale scale' _ _ hc hfloor hfloor'


/-! ## 7. Cohort-level structure of the unbounded model -/

/-- The fold step of `aggregate` without saturation: coordinate-wise sum. -/
def addVec (agg s : List Int) : List Int := List.zipWith (fun a v => a + v) agg s

theorem aggregate_id (dim : Nat) (sk : List (List Int)) :
    aggregate id dim sk = sk.foldl addVec (List.replicate dim 0) := rfl

theorem addVec_cons (a x : Int) (as xs : List Int) :
    addVec (a :: as) (x :: xs) = (a + x) :: addVec as xs := rfl

theorem addVec_nil_right (agg : List Int) : addVec agg [] = [] := by cases agg <;> rfl

/-- Unsaturated coordinate sums commute, whatever the lengths. This is the
fact that FAILS for `saturating_add` (`sat_add_not_associative`). -/
theorem addVec_right_comm : ∀ (init d s : List Int),
    addVec (addVec init d) s = addVec (addVec init s) d := by
  intro init
  induction init with
  | nil => intro d s; rfl
  | cons a as ih =>
    intro d s
    cases d with
    | nil => rw [addVec_nil_right]; cases s <;> rfl
    | cons x xs =>
      cases s with
      | nil => rw [addVec_nil_right]; rfl
      | cons y ys =>
        simp only [addVec_cons, ih xs ys]
        congr 1
        omega

theorem foldl_addVec_shift : ∀ (rest : List (List Int)) (init d : List Int),
    rest.foldl addVec (addVec init d) = addVec (rest.foldl addVec init) d := by
  intro rest
  induction rest with
  | nil => intro init d; rfl
  | cons s rest ih =>
    intro init d
    simp only [List.foldl_cons]
    rw [addVec_right_comm, ih]

theorem addVec_scaleVec (c : Int) : ∀ (init v : List Int),
    addVec init (scaleVec c v) = addVec (addVec init v) (v.map (fun x => (c - 1) * x)) := by
  intro init
  induction init with
  | nil => intro v; rfl
  | cons a as ih =>
    intro v
    cases v with
    | nil => rfl
    | cons x xs =>
      simp only [scaleVec_cons, List.map_cons, addVec_cons, ih xs]
      congr 1
      rw [Int.sub_mul, Int.one_mul]
      omega

theorem foldl_addVec_set (c : Int) (v : List Int) : ∀ (sk : List (List Int)) (i : Nat)
    (init : List Int), sk[i]? = some v →
    (sk.set i (scaleVec c v)).foldl addVec init
      = addVec (sk.foldl addVec init) (v.map (fun x => (c - 1) * x)) := by
  intro sk
  induction sk with
  | nil => intro i init h; simp at h
  | cons s rest ih =>
    intro i init h
    cases i with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h
      subst h
      simp only [List.set_cons_zero, List.foldl_cons]
      rw [addVec_scaleVec, foldl_addVec_shift]
    | succ i =>
      simp only [List.getElem?_cons_succ] at h
      simp only [List.set_cons_succ, List.foldl_cons]
      exact ih i _ h

/-- In the unbounded model, replacing worker `i`'s sketch `v` by `c · v`
changes the aggregate by exactly `(c − 1) · v`, so that worker's own
leave-one-out reference is unchanged. -/
theorem aggregate_id_set (c : Int) (sk : List (List Int)) (i : Nat) (v : List Int) (dim : Nat)
    (hv : sk[i]? = some v) :
    aggregate id dim (sk.set i (scaleVec c v)) = shiftAgg c (aggregate id dim sk) v := by
  rw [aggregate_id, aggregate_id, foldl_addVec_set c v sk i _ hv]
  rfl

theorem headD_set_scaleVec_length (c : Int) (sk : List (List Int)) (i : Nat) (v : List Int)
    (hv : sk[i]? = some v) :
    ((sk.set i (scaleVec c v)).headD []).length = (sk.headD []).length := by
  cases sk with
  | nil => simp at hv
  | cons s rest =>
    cases i with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hv
      subst hv
      simp [scaleVec]
    | succ i => rfl

/-- **Item 2, cohort level (unbounded model).** Fix any cohort and any worker
`i` whose sketch `v` opposes its leave-one-out consensus at some counted
coordinate. Then for EVERY amplification factor `c > 0` (and every cap
multiple) the worker's score after replacing `v` by `c · v` is at most 9999:
uniform amplification of a mixed-direction update cannot buy full marks.
This is the ADR 0070 claim as a theorem. It does NOT say the score cannot go
UP (see `break_scaling_through_cap_raises_score`), and it does not bound how
close to 10000 the score can get in terms of the opposed mass. -/
theorem amplified_mixed_update_never_full_marks (sk : List (List Int)) (capX100 : Nat)
    (i : Nat) (v : List Int) (c : Int) (hc : 0 < c) (hv : sk[i]? = some v)
    (hopp : HasOpposed (aggregate id (sk.headD []).length sk) v) (s : Int)
    (hs : (alignmentIdeal (sk.set i (scaleVec c v)) capX100)[i]? = some s) : s ≤ 9999 := by
  obtain ⟨_, v', hv', rfl⟩ := alignmentWith_getElem? id _ capX100 i s hs
  rw [List.getElem?_set_self', hv] at hv'
  cases hv'
  unfold workerScore
  rw [headD_set_scaleVec_length c sk i v hv, aggregate_id_set c sk i v _ hv]
  exact mixed_direction_never_full_marks _ _ (coordinateCap_pos _ _ _) (cohortScale_pos _) _ _
    (hasOpposed_scale c hc _ _ hopp)

/-- The unamplified special case: a worker that opposes its leave-one-out
consensus at any counted coordinate scores at most 9999. -/
theorem mixed_update_never_full_marks (sk : List (List Int)) (capX100 : Nat)
    (i : Nat) (v : List Int) (hv : sk[i]? = some v)
    (hopp : HasOpposed (aggregate id (sk.headD []).length sk) v) (s : Int)
    (hs : (alignmentIdeal sk capX100)[i]? = some s) : s ≤ 9999 := by
  obtain ⟨_, v', hv', rfl⟩ := alignmentWith_getElem? id _ capX100 i s hs
  rw [hv] at hv'
  cases hv'
  exact mixed_direction_never_full_marks _ _ (coordinateCap_pos _ _ _) (cohortScale_pos _) _ _ hopp

/-- Non-vacuity: the amplified worker of the Rust regression test
(`alignment.rs:257-269`) satisfies the hypothesis of the theorems above. At
coordinate 3 the leave-one-out sum is `400 − (−100) = 500 > 0` while the
worker's own value is `−100 < 0`. -/
theorem rust_amplitude_vector_is_opposed :
    HasOpposed
      (aggregate id ((honest5 [100, 100, 100, 100] ++ [[100, 100, 100, -100]]).headD []).length
        (honest5 [100, 100, 100, 100] ++ [[100, 100, 100, -100]]))
      [100, 100, 100, -100] :=
  hasOpposed_of_index _ _ 3 400 (-100) (by decide) (by decide) (Or.inl (by decide))

/-- The Rust regression test checks the amplification factor 3 and gets 5000
both times. This generalises it (unbounded model): for EVERY factor `c > 0`
the amplified worker of that test scores at most 9999. -/
theorem rust_amplitude_any_factor (c : Int) (hc : 0 < c) (s : Int)
    (hs : (alignmentIdeal
      ((honest5 [100, 100, 100, 100] ++ [[100, 100, 100, -100]]).set 5
        (scaleVec c [100, 100, 100, -100])) 400)[5]? = some s) : s ≤ 9999 :=
  amplified_mixed_update_never_full_marks _ 400 5 [100, 100, 100, -100] c hc (by decide)
    rust_amplitude_vector_is_opposed s hs

/-! ### Symmetry under negation (item 5) -/

/-- Every worker's sketch negated. -/
def negCohort (sk : List (List Int)) : List (List Int) := sk.map (fun s => s.map (fun x => -x))

theorem clampI_neg (cap x : Int) (hcap : 0 ≤ cap) :
    clampI (-cap) cap (-x) = -clampI (-cap) cap x := by
  unfold clampI
  repeat' split
  all_goals omega

theorem absI_neg (x : Int) : absI (-x) = absI x := by
  unfold absI
  repeat' split
  all_goals omega

theorem addVec_neg : ∀ (a s : List Int),
    addVec (a.map (fun x => -x)) (s.map (fun x => -x)) = (addVec a s).map (fun x => -x) := by
  intro a
  induction a with
  | nil => intro s; rfl
  | cons x xs ih =>
    intro s
    cases s with
    | nil => rfl
    | cons y ys =>
      simp only [List.map_cons, addVec_cons, ih ys]
      congr 1
      omega

theorem foldl_addVec_neg : ∀ (sk : List (List Int)) (init : List Int),
    (negCohort sk).foldl addVec (init.map (fun x => -x))
      = (sk.foldl addVec init).map (fun x => -x) := by
  intro sk
  induction sk with
  | nil => intro init; rfl
  | cons s rest ih =>
    intro init
    show (negCohort rest).foldl addVec (addVec (init.map (fun x => -x)) (s.map (fun x => -x))) = _
    rw [addVec_neg, ih]
    rfl

theorem aggregate_id_neg (dim : Nat) (sk : List (List Int)) :
    aggregate id dim (negCohort sk) = (aggregate id dim sk).map (fun x => -x) := by
  rw [aggregate_id, aggregate_id, ← foldl_addVec_neg]
  simp

theorem coordinateCap_id_neg (sk : List (List Int)) (capX100 : Nat) :
    coordinateCap id (negCohort sk) capX100 = coordinateCap id sk capX100 := by
  unfold coordinateCap negCohort
  rw [← List.map_flatten, List.map_map]
  have h : ((fun v => id (absI v)) ∘ fun x : Int => -x) = fun v => id (absI v) := by
    funext v
    simp only [Function.comp_apply, absI_neg]
  rw [h]

theorem rawNormGo_id_neg (cap : Int) (hcap : 0 ≤ cap) : ∀ (agg v : List Int) (t n : Int),
    rawNormGo id cap t n (agg.map (fun x => -x)) (v.map (fun x => -x))
      = rawNormGo id cap t n agg v := by
  intro agg
  induction agg with
  | nil => intro v t n; cases v <;> rfl
  | cons a as ih =>
    intro v t n
    cases v with
    | nil => rfl
    | cons x xs =>
      simp only [List.map_cons]
      rw [rawNormGo_id_cons, rawNormGo_id_cons]
      have e : -a - -x = -(a - x) := by omega
      rw [e, Int.sign_neg, clampI_neg cap x hcap, Int.neg_mul_neg, absI_neg]
      split
      · split
        · exact ih xs t n
        · omega
      · split
        · omega
        · exact ih xs _ _

theorem negCohort_headD_length (sk : List (List Int)) :
    ((negCohort sk).headD []).length = (sk.headD []).length := by
  cases sk <;> simp [negCohort]

theorem rejects_neg (sk : List (List Int)) : rejects (negCohort sk) = rejects sk := by
  unfold rejects
  rw [negCohort_headD_length]
  unfold negCohort
  rw [List.isEmpty_map, List.any_map]
  congr 1
  congr 1
  funext s
  simp

theorem rawNormGo_cohort_neg (sk : List (List Int)) (capX100 : Nat) (v : List Int) :
    rawNormGo id (coordinateCap id (negCohort sk) capX100) 0 0
        (aggregate id ((negCohort sk).headD []).length (negCohort sk)) (v.map (fun x => -x))
      = rawNormGo id (coordinateCap id sk capX100) 0 0
          (aggregate id (sk.headD []).length sk) v := by
  rw [coordinateCap_id_neg, negCohort_headD_length, aggregate_id_neg]
  exact rawNormGo_id_neg _ (by have := coordinateCap_pos id sk capX100; omega) _ _ _ _

theorem rawNorms_id_neg (sk : List (List Int)) (capX100 : Nat) :
    rawNorms id (negCohort sk) capX100 = rawNorms id sk capX100 := by
  unfold rawNorms
  show List.map _ (List.map _ sk) = _
  rw [List.map_map]
  apply List.map_congr_left
  intro v _
  exact rawNormGo_cohort_neg sk capX100 v

/-- **Item 5 (negation symmetry), unbounded model.** Negating every worker's
sketch leaves every score unchanged: the score measures agreement with the
peers' direction, not the direction itself. (For the exact model this holds
only away from `i128::MIN`, which has no negation.) -/
theorem alignmentIdeal_neg (sk : List (List Int)) (capX100 : Nat) :
    alignmentIdeal (negCohort sk) capX100 = alignmentIdeal sk capX100 := by
  unfold alignmentIdeal
  cases hr : rejects sk with
  | true =>
    rw [alignmentWith_eq_nil id sk capX100 hr,
      alignmentWith_eq_nil id _ capX100 (by rw [rejects_neg]; exact hr)]
  | false =>
    rw [alignmentWith_eq_map id sk capX100 hr,
      alignmentWith_eq_map id _ capX100 (by rw [rejects_neg]; exact hr)]
    show List.map _ (List.map _ sk) = _
    rw [List.map_map]
    apply List.map_congr_left
    intro v _
    show workerScore id (negCohort sk) capX100 (v.map (fun x => -x)) = workerScore id sk capX100 v
    unfold workerScore
    rw [rawNorms_id_neg, rawNormGo_cohort_neg]

/-! ### Invariance under reordering the cohort (item 5) -/

theorem uniform_perm {d : Nat} {sk sk' : List (List Int)} (h : Uniform d sk) (p : sk.Perm sk') :
    Uniform d sk' := by
  obtain ⟨hne, hpos, hall⟩ := h
  refine ⟨?_, hpos, fun s hs => hall s (p.mem_iff.mpr hs)⟩
  intro hnil
  subst hnil
  exact hne (List.Perm.eq_nil p)

theorem rejects_perm {sk sk' : List (List Int)} (p : sk.Perm sk') : rejects sk = rejects sk' := by
  cases hr : rejects sk with
  | false =>
    exact (rejects_eq_false_of_uniform (uniform_perm (uniform_of_rejects_eq_false hr) p)).symm
  | true =>
    cases hr' : rejects sk' with
    | true => rfl
    | false =>
      have := rejects_eq_false_of_uniform (uniform_perm (uniform_of_rejects_eq_false hr') p.symm)
      rw [this] at hr
      exact absurd hr (by decide)

theorem aggregate_id_perm (dim : Nat) {sk sk' : List (List Int)} (p : sk.Perm sk') :
    aggregate id dim sk = aggregate id dim sk' := by
  rw [aggregate_id, aggregate_id]
  exact p.foldl_eq' (fun x _ y _ z => addVec_right_comm z x y) _

theorem coordinateCap_id_perm (capX100 : Nat) {sk sk' : List (List Int)} (p : sk.Perm sk') :
    coordinateCap id sk capX100 = coordinateCap id sk' capX100 := by
  unfold coordinateCap
  rw [medianOf_perm (p.flatten.map _)]

theorem rawNorms_id_perm (capX100 : Nat) {d : Nat} {sk sk' : List (List Int)}
    (hu : Uniform d sk) (p : sk.Perm sk') :
    (rawNorms id sk capX100).Perm (rawNorms id sk' capX100) := by
  unfold rawNorms
  rw [headD_length_of_uniform hu, headD_length_of_uniform (uniform_perm hu p),
    aggregate_id_perm d p, coordinateCap_id_perm capX100 p]
  exact p.map _

/-- **Item 5 (permutation invariance), unbounded model.** The score a given
sketch receives does not depend on the order of the cohort. -/
theorem workerScore_id_perm (capX100 : Nat) {d : Nat} {sk sk' : List (List Int)}
    (hu : Uniform d sk) (p : sk.Perm sk') (v : List Int) :
    workerScore id sk capX100 v = workerScore id sk' capX100 v := by
  unfold workerScore
  have hs : cohortScale ((rawNorms id sk capX100).map Prod.snd)
      = cohortScale ((rawNorms id sk' capX100).map Prod.snd) := by
    unfold cohortScale
    rw [medianOf_perm ((rawNorms_id_perm capX100 hu p).map _)]
  rw [hs, headD_length_of_uniform hu, headD_length_of_uniform (uniform_perm hu p),
    aggregate_id_perm d p, coordinateCap_id_perm capX100 p]

/-- **Item 5 (permutation invariance), unbounded model, output form.**
Reordering the cohort reorders the scores the same way and changes none. -/
theorem alignmentIdeal_perm (capX100 : Nat) {sk sk' : List (List Int)} (p : sk.Perm sk') :
    (alignmentIdeal sk capX100).Perm (alignmentIdeal sk' capX100) := by
  unfold alignmentIdeal
  cases hr : rejects sk with
  | true =>
    rw [alignmentWith_eq_nil id sk capX100 hr,
      alignmentWith_eq_nil id sk' capX100 (by rw [← rejects_perm p]; exact hr)]
  | false =>
    rw [alignmentWith_eq_map id sk capX100 hr,
      alignmentWith_eq_map id sk' capX100 (by rw [← rejects_perm p]; exact hr)]
    have hf : workerScore id sk' capX100 = workerScore id sk capX100 :=
      funext (fun v => (workerScore_id_perm capX100 (uniform_of_rejects_eq_false hr) p v).symm)
    rw [hf]
    exact p.map _


/-! ## 8. Break theorems for the alignment score

Each theorem evaluates the EXACT model on a small concrete cohort with the
runtime cap multiple (`alignmentCapX100 = 400`). They are counterexamples to
properties one might hope for; they are statements about `alignment_bps`, not
claims that the scenario is profitable once audits and the reward formula are
taken into account (the reward formula is outside this file). Opened values
are bounded at `chain/pallets/aggregation/src/lib.rs:2423` by
`|value| <= max_l2_norm_quantized`; apart from the one instance that sits
deliberately at the `i128` boundary, every vector below is tiny compared with
the test-suite bound `10 * 2^24` (`chain/pallets/aggregation/src/tests.rs:317`).
Every output in this section and in §9 was also reproduced by compiling the two
Rust files standalone (see §3, "Differential vectors"). -/

/-- **Break (item 2, below the floor).** Below the cohort norm floor, uniform
scaling DOES buy score: the free-rider of the Rust test scores 84, the same
direction at 3× scores 254 and at 50× scores 4237. Consistent with
`finalScore_below_floor_mono`; this is the intended discount, seen as a lever. -/
theorem break_scaling_below_floor_raises_score :
    (alignmentBps (honest5 [100, 200, -150, 300, -250, 180] ++ [[1, 2, -1, 3, -2, 1]]) 400)[5]?
        = some 84
      ∧ (alignmentBps (honest5 [100, 200, -150, 300, -250, 180] ++ [[3, 6, -3, 9, -6, 3]]) 400)[5]?
        = some 254
      ∧ (alignmentBps
          (honest5 [100, 200, -150, 300, -250, 180] ++ [[50, 100, -50, 150, -100, 50]]) 400)[5]?
        = some 4237 := by
  decide +kernel

/-- **Break (item 2, through the coordinate cap).** "Once a worker's norm is at
or above the cohort floor, scaling up cannot raise its score" is FALSE.

Worker 5 opens `[10, 10, 10, -400]` against five honest `[100, 100, 100, 100]`:
small agreement on three coordinates, large disagreement on one. Its
`(raw, norm)` is `(-370, 430)`, its norm 430 is above the cohort floor 300, and
it scores −8604. Multiplying the same sketch by 100 gives
`[1000, 1000, 1000, -40000]`; the cap flattens every coordinate to ±400, the
magnitude imbalance disappears, `(raw, norm)` becomes `(800, 1600)` against a
floor of 400, and the score becomes +5000. (It also drags every honest score
from 10000 down to 5000, because the unclipped −40000 flips the honest
workers' leave-one-out sign at that coordinate.) The amplified worker still
cannot reach 10000 (`amplified_mixed_update_never_full_marks`). -/
theorem break_scaling_through_cap_raises_score :
    alignmentBps (honest5 [100, 100, 100, 100] ++ [[10, 10, 10, -400]]) 400
        = [10000, 10000, 10000, 10000, 10000, -8604]
      ∧ alignmentBps (honest5 [100, 100, 100, 100] ++ [[1000, 1000, 1000, -40000]]) 400
        = [5000, 5000, 5000, 5000, 5000, 5000]
      ∧ (rawNorms sat128 (honest5 [100, 100, 100, 100] ++ [[10, 10, 10, -400]]) 400)[5]?
        = some (-370, 430)
      ∧ cohortScale ((rawNorms sat128
          (honest5 [100, 100, 100, 100] ++ [[10, 10, 10, -400]]) 400).map Prod.snd) = 300
      ∧ (rawNorms sat128 (honest5 [100, 100, 100, 100] ++ [[1000, 1000, 1000, -40000]]) 400)[5]?
        = some (800, 1600)
      ∧ cohortScale ((rawNorms sat128
          (honest5 [100, 100, 100, 100] ++ [[1000, 1000, 1000, -40000]]) 400).map Prod.snd)
        = 400 := by
  decide +kernel

/-- **Break (item 3 i, copy).** A worker that opens exactly a peer's values
(worker 2 copies worker 0) scores exactly what the peer scores. General form:
`alignmentBps_equal_sketch_equal_score`. Alignment carries no evidence of who
did the training. -/
theorem break_copy_scores_like_original :
    alignmentBps [[100, 200, -150, 300], [110, 190, -160, 310], [100, 200, -150, 300]] 400
      = [10000, 10000, 10000] := by
  decide +kernel

/-- **Break (item 3 i, scaled copy / direction guess).** A worker that opens a
plausible direction without training scores full marks, and can outscore an
honest peer:

* an average of the two honest sketches scores 10000 while honest worker 0
  scores 9868;
* twice the direction scores 10000 while honest worker 0 scores 9740;
* a sign-only vector `[200, 200, -200, 200]` (correct signs, no magnitude
  information at all) scores 10000 while honest worker 0 scores 9740;
* half the direction is discounted to 5000 — the discount is on magnitude
  only, so the cheapest full-marks strategy is "right signs, large enough". -/
theorem break_direction_guess_scores_full_marks :
    alignmentBps [[100, 200, -150, 300], [110, 190, -160, 310], [105, 195, -155, 305]] 400
        = [9868, 10000, 10000]
      ∧ alignmentBps [[100, 200, -150, 300], [110, 190, -160, 310], [210, 390, -310, 610]] 400
        = [9740, 10000, 10000]
      ∧ alignmentBps [[100, 200, -150, 300], [110, 190, -160, 310], [200, 200, -200, 200]] 400
        = [9740, 10000, 10000]
      ∧ alignmentBps [[100, 200, -150, 300], [110, 190, -160, 310], [50, 100, -75, 150]] 400
        = [10000, 10000, 5000] := by
  decide +kernel

/-- **Break (item 3 ii, cohort of 3).** With `MinWorkersPerShard = 3`, two
colluding workers decide the honest third worker's alignment. Colluders open
`[-101, -200, 150, -300]`, i.e. the negation of the honest sketch plus one unit
on one coordinate: the honest worker scores −10000 and both colluders score
+10000 (their only counted coordinate is the one where they out-vote the
honest worker; the others cancel exactly and are skipped). -/
theorem break_two_of_three_invert_honest_score :
    alignmentBps [[100, 200, -150, 300], [-101, -200, 150, -300], [-101, -200, 150, -300]] 400
      = [-10000, 10000, 10000] := by
  decide +kernel

/-- The same attack without knowing the honest sketch: any common direction
with larger magnitude suffices to make the honest worker negative (−8333)
while the colluders take full marks. -/
theorem break_two_of_three_generic_direction :
    alignmentBps [[100, 200, -150, 300], [-300, -300, 300, -300], [-300, -300, 300, -300]] 400
      = [-8333, 10000, 10000] := by
  decide +kernel

/-- **Break (item 3 ii, magnitude floor).** Two of three workers also control
the cohort norm floor (`median3_two_colluders_control`). Opening the honest
direction at 100× magnitude, they keep full marks and reduce the honest
worker — who is perfectly aligned with them — to 100 bps, the score of a
free-rider. -/
theorem break_majority_inflates_floor :
    alignmentBps
      [[100, 200, -150, 300], [10000, 20000, -15000, 30000], [10000, 20000, -15000, 30000]] 400
      = [100, 10000, 10000] := by
  decide +kernel

/-- **Break (sign control needs a coalition of ONE).** The aggregate and the
leave-one-out sum use UNCLIPPED values (`alignment.rs:57`, `alignment.rs:71`);
only the worker's own term is clipped (`alignment.rs:76`). So a single worker
whose magnitude exceeds the sum of its peers dictates every peer's
leave-one-out sign. Here two identical honest workers are driven to −10000 by
one opponent (who also scores −10000: this is sabotage, not profit). -/
theorem break_one_worker_inverts_cohort_of_three :
    alignmentBps [[100, 200, -150, 300], [-300, -500, 400, -700], [100, 200, -150, 300]] 400
      = [-10000, -10000, -10000] := by
  decide +kernel

/-- The same with a cohort of five: one worker drives four identical honest
workers to −10000. At this size the robust statistic does run and flags the
attacker (index 4), which under ADR 0070 triggers an audit of the whole cohort
rather than excluding or penalising index 4. -/
theorem break_one_worker_inverts_cohort_of_five :
    alignmentBps (List.replicate 4 [100, 200, -150, 300] ++ [[-500, -900, 700, -1300]]) 400
        = [-10000, -10000, -10000, -10000, -10000]
      ∧ excludedParticipants
          (List.replicate 4 [100, 200, -150, 300] ++ [[-500, -900, 700, -1300]]) runtimeParams
        = [4] := by
  decide +kernel

/-- **Break (unflagged single-worker damage, cohort of five).** One worker that
deviates hugely on a single coordinate (1 of 4, within the outlier coordinate
budget) is NOT flagged, yet halves the alignment of all four honest workers
(10000 → 5000). -/
theorem break_one_unflagged_worker_halves_honest_scores :
    alignmentBps (List.replicate 5 [100, 100, 100, 100]) 400 = [10000, 10000, 10000, 10000, 10000]
      ∧ alignmentBps (List.replicate 4 [100, 100, 100, 100] ++ [[100, 100, 100, -40000]]) 400
        = [5000, 5000, 5000, 5000, -1428]
      ∧ excludedParticipants
          (List.replicate 4 [100, 100, 100, 100] ++ [[100, 100, 100, -40000]]) runtimeParams
        = [] := by
  decide +kernel

/-- `saturating_add` is not associative. This is why the permutation and
scaling theorems are stated for the unbounded model. -/
theorem sat_add_not_associative :
    sat128 (sat128 (i128Max + i128Max) + i128Min) = -1
      ∧ sat128 (i128Max + sat128 (i128Max + i128Min)) = i128Max - 1 := by
  decide +kernel

/-- **Break (exact model is order-dependent at the `i128` boundary).** Swapping
two workers changes another worker's score from 0 to 10000. The inputs are far
outside the accepted range (`max_l2_norm_quantized`), so this is a statement
about the arithmetic, not an attack; within the bound of
`alignment_exact_eq_ideal_of_bounded` the exact model inherits
`alignmentIdeal_perm`. -/
theorem break_exact_model_order_dependent_at_i128_boundary :
    alignmentBps [[i128Max], [i128Max], [i128Min], [1]] 400 = [-100, -100, -100, 0]
      ∧ alignmentBps [[i128Max], [i128Min], [i128Max], [1]] 400 = [0, -100, 0, 10000] := by
  decide +kernel

/-! ## 9. The robust outlier statistic (item 4)

What a flag does, per ADR 0070
(`docs/adr/0070-math-review-economic-and-statistical-boundaries.md`, "Statistical
anomalies trigger audits of the ENTIRE frozen cohort ... MAD itself causes no
individual exclusion or penalty") and `robust.rs:14-16`: a nonempty flag set
requests evidence from the whole cohort and holds the round. It does not
exclude, slash or unmask the flagged worker. So "an honest worker is flagged"
below means "the honest worker's cohort is sent to audit", not "the honest
worker is punished"; and "a poisoner is not flagged" means "the statistic does
not request an audit", not "the poison is accepted as verified". -/

/-- The statistic is skipped for every cohort below `max(min_cohort, 1)`
(`robust.rs:139-141`), for every parameter choice and every input. -/
theorem robust_not_applicable_below_min (sk : List (List Int)) (p : RobustParams)
    (h : sk.length < max p.minCohort 1) :
    isApplicable sk p = false ∧ excludedParticipants sk p = [] := by
  have hw : u32Wrap sk.length < max p.minCohort 1 :=
    Nat.lt_of_le_of_lt (Nat.mod_le _ _) h
  have ha : isApplicable sk p = false := by
    unfold isApplicable
    simp only [hw, ↓reduceIte]
  refine ⟨ha, ?_⟩
  unfold excludedParticipants
  rw [ha]
  rfl

/-- **Item 4 (unreachability at current constants).** With exactly
`MinWorkersPerShard = 3` workers in the round and `MinRobustCohort = 5`, the
MAD path never runs: `is_applicable` is false and nobody can be flagged, for
every input. This confirms `docs/OPEN_ISSUES_2026-11-12.md` §6 for the
function, i.e. CONDITIONALLY on the round having fewer than 5 participants.

That a round has at most 3 participants is NOT proved here. It was read in the
code at the pinned commit: `TaskAssignments` is written only at
`chain/pallets/task-registry/src/lib.rs:1332` and `:2728`, both from
`assign_shards(.., MinWorkersPerShard)` on a `Pending` task; `assign_shards`
returns `None` unless the max-flow saturates every shard at exactly
`workers_per_shard` distinct workers
(`chain/pallets/task-registry/src/scheduler.rs:83-89`, `:125-127`); admission
requires the `(worker, shard)` pair to be in that assignment
(`chain/pallets/fl-pow/src/lib.rs:1692-1697`); and no code path returns an
`Assigned` task to `Pending`. A runtime that raised `MinWorkersPerShard` to 5
or more would make the path reachable. -/
theorem robust_never_runs_at_min_workers_per_shard (sk : List (List Int))
    (h : sk.length = Params.minWorkersPerShard) :
    isApplicable sk runtimeParams = false ∧ excludedParticipants sk runtimeParams = [] := by
  apply robust_not_applicable_below_min
  rw [h]
  decide

/-- The same for every cohort strictly below `MinRobustCohort`, i.e. sizes 0-4,
and for any other tunables. -/
theorem robust_never_runs_below_min_robust_cohort (sk : List (List Int)) (p : RobustParams)
    (hp : p.minCohort = Params.minRobustCohort) (h : sk.length < Params.minRobustCohort) :
    isApplicable sk p = false ∧ excludedParticipants sk p = [] := by
  apply robust_not_applicable_below_min
  rw [hp]
  exact Nat.lt_of_lt_of_le h (Nat.le_max_left _ _)

/-- The bound is tight: at exactly five workers the statistic runs and can flag.
The remaining instances of §9 are therefore properties of the function at
cohort sizes the current scheduler does not produce. -/
theorem robust_runs_at_five :
    isApplicable (List.replicate 4 [100, 200, -150, 300] ++ [[-500, -900, 700, -1300]])
        runtimeParams = true
      ∧ excludedParticipants
          (List.replicate 4 [100, 200, -150, 300] ++ [[-500, -900, 700, -1300]]) runtimeParams
        = [4] := by
  decide +kernel

/-- **Break (3 of 5 frame the honest minority).** Three colluders open the
same poisoned sketch; the two honest workers (indices 3 and 4, nearly
identical to each other) are the flagged outliers and no colluder is flagged.
On the same cohort the alignment score gives the colluders full marks and the
honest workers −9493 and −9531. An all-honest cohort of the same shape flags nobody.
Consequence per ADR 0070: a whole-cohort audit, not a penalty on 3 and 4. -/
theorem break_three_of_five_flag_honest_minority :
    excludedParticipants
        [[-110, -210, 160, -310], [-110, -210, 160, -310], [-110, -210, 160, -310],
         [100, 200, -150, 300], [101, 199, -151, 302]] runtimeParams = [3, 4]
      ∧ alignmentBps
        [[-110, -210, 160, -310], [-110, -210, 160, -310], [-110, -210, 160, -310],
         [100, 200, -150, 300], [101, 199, -151, 302]] 400 = [10000, 10000, 10000, -9493, -9531]
      ∧ excludedParticipants
        [[100, 200, -150, 300], [101, 199, -151, 302], [99, 201, -149, 298],
         [100, 200, -150, 300], [101, 199, -151, 302]] runtimeParams = [] := by
  decide +kernel

/-- An honest cohort of five for the bounded-deviation instances:
`rows[i][c] = 1000 + 7c + 3i`, the generator of the Rust tests at 5 × 4. -/
def honestGrid5 : List (List Int) :=
  (List.range 5).map (fun (i : Nat) => (List.range 4).map (fun (c : Nat) => 1000 + (c : Int) * 7 + (i : Int) * 3))

/-- **Break (bounded deviation on every coordinate).** Worker 4 replaces its
honest row `[1012, 1019, 1026, 1033]` by `[1041, 1048, 1055, 1062]`: +29 on
EVERY opened coordinate, where the other four honest rows span only 9 (and
all five honest rows span 12). Nobody is flagged, the aggregate moves by +29 at every coordinate, and the
poisoner keeps a full alignment score. The bound is exact: one more unit
(`+30`) is flagged. The slack is `3.5 × max(MAD, 1% of the median magnitude)`
per coordinate, per worker. -/
theorem break_bounded_deviation_unflagged :
    excludedParticipants honestGrid5 runtimeParams = []
      ∧ excludedParticipants (honestGrid5.set 4 [1041, 1048, 1055, 1062]) runtimeParams = []
      ∧ aggregate sat128 4 honestGrid5 = [5030, 5065, 5100, 5135]
      ∧ aggregate sat128 4 (honestGrid5.set 4 [1041, 1048, 1055, 1062]) = [5059, 5094, 5129, 5164]
      ∧ (alignmentBps (honestGrid5.set 4 [1041, 1048, 1055, 1062]) 400)[4]? = some 10000
      ∧ excludedParticipants (honestGrid5.set 4 [1042, 1049, 1056, 1063]) runtimeParams = [4] := by
  decide +kernel

/-- **Break (sparse poisoning within the coordinate budget).** A deviation of
any size on at most `coord_budget` coordinates is never flagged. Here worker 4
opens 900000 instead of 1012 at one coordinate of four (budget
`max(4 · 20%, 1) = 1`, and the test is strictly-greater): nobody is flagged and
the aggregate at that coordinate moves from 5030 to 904018. The Rust test
`an_outlier_within_the_coordinate_budget_is_not_flagged` (`robust.rs:215-228`)
asserts the same behaviour as intended. -/
theorem break_sparse_poison_within_budget_unflagged :
    excludedParticipants (honestGrid5.set 4 [900000, 1019, 1026, 1033]) runtimeParams = []
      ∧ coordBudget 4 runtimeParams.coordBudgetBps = 1
      ∧ aggregate sat128 4 (honestGrid5.set 4 [900000, 1019, 1026, 1033])
        = [904018, 5065, 5100, 5135] := by
  decide +kernel

/-- The opened projection of a full update vector at the sampled indices. -/
def project (idx : List Nat) (v : List Int) : List Int := idx.map (fun k => v.getD k 0)

/-- **Blindness to unopened coordinates (by construction).** Both statistics
are functions of the opened projection only: two cohorts of full updates that
agree on the opened indices get identical flags and identical alignment
scores, whatever they do elsewhere. The model says nothing about HOW the
indices are sampled or how likely a poisoned coordinate is to be opened. -/
theorem blind_to_unopened_coordinates (idx : List Nat) (full full' : List (List Int))
    (p : RobustParams) (capX100 : Nat)
    (h : full.map (project idx) = full'.map (project idx)) :
    excludedParticipants (full.map (project idx)) p = excludedParticipants (full'.map (project idx)) p
      ∧ alignmentBps (full.map (project idx)) capX100
        = alignmentBps (full'.map (project idx)) capX100 := by
  rw [h]
  exact ⟨rfl, rfl⟩

/-- **Break (poison at an unopened coordinate).** Five workers, six-dimensional
updates, coordinates `[0, 2, 3, 5]` opened. Worker 4 adds 10^9 at unopened
coordinate 1: the opened projections are identical to the honest cohort's, so
nobody is flagged and every alignment score is unchanged, while the full
aggregate at coordinate 1 moves by 10^9. -/
theorem break_poison_at_unopened_coordinate :
    let honest : List (List Int) := List.replicate 5 [100, 200, -150, 300, 50, -80]
    let poisoned : List (List Int) :=
      List.replicate 4 [100, 200, -150, 300, 50, -80] ++ [[100, 1000000200, -150, 300, 50, -80]]
    let idx : List Nat := [0, 2, 3, 5]
    honest.map (project idx) = poisoned.map (project idx)
      ∧ excludedParticipants (poisoned.map (project idx)) runtimeParams = []
      ∧ alignmentBps (poisoned.map (project idx)) 400 = [10000, 10000, 10000, 10000, 10000]
      ∧ aggregate sat128 6 honest = [500, 1000, -750, 1500, 250, -400]
      ∧ aggregate sat128 6 poisoned = [500, 1000001000, -750, 1500, 250, -400] := by
  decide +kernel

/-- **Break (the robust statistic is not negation-symmetric).** At an even
cohort size `sorted[len / 2]` is the upper median, so mirroring every sketch
changes who is flagged: the cohort below flags nobody, its negation flags
worker 5. (The alignment score IS negation-symmetric: `alignmentIdeal_neg`.) -/
theorem break_robust_not_negation_symmetric :
    excludedParticipants [[0, 0], [0, 0], [0, 0], [1, 1], [1, 1], [4, 4]] runtimeParams = []
      ∧ excludedParticipants (negCohort [[0, 0], [0, 0], [0, 0], [1, 1], [1, 1], [4, 4]])
          runtimeParams = [5] := by
  decide +kernel

theorem madEff_perm (p : RobustParams) {column column' : List Int} (h : column.Perm column') :
    madEff p column = madEff p column' := by
  unfold madEff
  rw [medianOf_perm h, medianOf_perm (h.map (fun v => sat128 (absI v))),
    medianOf_perm (h.map (fun v => sat128 (absI (sat128 (v - medianOf column')))))]

/-- **Item 5 (permutation invariance of the robust statistic, per coordinate),
exact model.** Whether a value is an outlier at a coordinate depends on the
cohort only through the multiset of values at that coordinate, not on the
order of the workers. Since `coordFlags` maps this verdict over the column in
cohort order, reordering the cohort reorders the per-worker outlier counts and
changes none (the lift to `excludedParticipants`, whose output is a list of
positional indices, is checked on instances only). -/
theorem coordVerdict_perm (p : RobustParams) {column column' : List Int}
    (h : column.Perm column') (v : Int) : coordVerdict p column v = coordVerdict p column' v := by
  unfold coordVerdict
  rw [madEff_perm p h, medianOf_perm h]

/-- Instance of the lift: rotating the 3-of-5 cohort rotates the flagged
indices with it. -/
theorem robust_flags_follow_the_worker :
    excludedParticipants
        [[100, 200, -150, 300], [-110, -210, 160, -310], [-110, -210, 160, -310],
         [101, 199, -151, 302], [-110, -210, 160, -310]] runtimeParams = [0, 3] := by
  decide +kernel


/-! ## 10. The exact model equals the unbounded model on bounded inputs

The theorems of §6-§7 are about `alignmentIdeal`. This section proves that
`alignmentBps` (saturating `i128`) computes the same list whenever the opened
values are bounded by some `B` with enough headroom, so those theorems
transfer to the exact model inside that envelope. `B` plays the role of the
task's `max_l2_norm_quantized` (`chain/pallets/aggregation/src/lib.rs:2423`),
which is a creator-declared `u128` (`chain/pallets/task-registry/src/types.rs:261`),
not a runtime constant: the hypotheses below are conditions on the task
configuration, and nothing in this file proves the chain enforces them. -/

/-- Every entry of `l` lies in `[-B, B]`. -/
def Bounded (B : Int) (l : List Int) : Prop := ∀ x ∈ l, -B ≤ x ∧ x ≤ B

theorem bounded_cons {B a : Int} {l : List Int} :
    Bounded B (a :: l) ↔ (-B ≤ a ∧ a ≤ B) ∧ Bounded B l := List.forall_mem_cons

theorem sat128_of_range (x : Int) (h1 : -i128Max ≤ x) (h2 : x ≤ i128Max) : sat128 x = x := by
  unfold sat128 i128Min
  unfold i128Max at *
  split
  · omega
  · split
    · omega
    · rfl

theorem rawNormGo_cons (sat : Int → Int) (cap t n a v : Int) (as vs : List Int) :
    rawNormGo sat cap t n (a :: as) (v :: vs)
      = if sat (a - v) = 0 then rawNormGo sat cap t n as vs
        else rawNormGo sat cap
          (sat (t + sat (clampI (-cap) cap v * Int.sign (sat (a - v)))))
          (sat (n + sat (absI (clampI (-cap) cap v)))) as vs := rfl

theorem addVec_sat_eq (B K : Int) (hK : K + B ≤ i128Max) : ∀ (init s : List Int),
    Bounded K init → Bounded B s →
    List.zipWith (fun a v => sat128 (a + v)) init s = addVec init s
      ∧ Bounded (K + B) (addVec init s) := by
  intro init
  induction init with
  | nil => intro s _ _; exact ⟨rfl, fun x hx => by cases hx⟩
  | cons a as ih =>
    intro s hinit hs
    cases s with
    | nil => exact ⟨rfl, fun x hx => by cases hx⟩
    | cons x xs =>
      rw [bounded_cons] at hinit hs
      obtain ⟨e, b⟩ := ih xs hinit.2 hs.2
      have hsat : sat128 (a + x) = a + x := sat128_of_range _ (by omega) (by omega)
      refine ⟨?_, ?_⟩
      · show sat128 (a + x) :: List.zipWith (fun a v => sat128 (a + v)) as xs = _
        rw [hsat, e]
        rfl
      · rw [addVec_cons, bounded_cons]
        exact ⟨by omega, b⟩

theorem aggregate_sat_eq (B : Int) (hB : 0 ≤ B) : ∀ (sk : List (List Int)) (init : List Int)
    (K : Int), K + (sk.length : Int) * B ≤ i128Max → Bounded K init → (∀ s ∈ sk, Bounded B s) →
    sk.foldl (fun agg s => List.zipWith (fun a v => sat128 (a + v)) agg s) init
        = sk.foldl addVec init
      ∧ Bounded (K + (sk.length : Int) * B) (sk.foldl addVec init) := by
  intro sk
  induction sk with
  | nil =>
    intro init K _ hinit _
    refine ⟨rfl, ?_⟩
    intro x hx
    have := hinit x hx
    simp only [List.length_nil]
    omega
  | cons s rest ih =>
    intro init K hK hinit hsk
    have e : ((s :: rest).length : Int) * B = (rest.length : Int) * B + B := by
      rw [List.length_cons, Int.natCast_add_one, Int.add_mul, Int.one_mul]
    have hpos : 0 ≤ (rest.length : Int) * B := Int.mul_nonneg (Int.natCast_nonneg _) hB
    rw [e] at hK ⊢
    obtain ⟨e1, b1⟩ := addVec_sat_eq B K (by omega) init s hinit (hsk s List.mem_cons_self)
    obtain ⟨e2, b2⟩ := ih (addVec init s) (K + B) (by omega) b1
      (fun s' hs' => hsk s' (List.mem_cons_of_mem _ hs'))
    simp only [List.foldl_cons]
    rw [e1]
    refine ⟨e2, ?_⟩
    intro x hx
    have := b2 x hx
    omega

theorem coordinateCap_sat_eq (B : Int) (hB : 0 ≤ B) (sk : List (List Int)) (capX100 : Nat)
    (hB' : B ≤ i128Max) (hcap : B * (capX100 : Int) ≤ i128Max) (hsk : ∀ s ∈ sk, Bounded B s) :
    coordinateCap sat128 sk capX100 = coordinateCap id sk capX100 := by
  have hentry : ∀ v ∈ sk.flatten, 0 ≤ absI v ∧ absI v ≤ B := by
    intro v hv
    obtain ⟨s, hs, hvs⟩ := List.mem_flatten.mp hv
    have := hsk s hs v hvs
    rcases absI_cases v with ⟨_, e⟩ | ⟨_, e⟩ <;> omega
  have hmap : sk.flatten.map (fun v => sat128 (absI v)) = sk.flatten.map (fun v => id (absI v)) := by
    apply List.map_congr_left
    intro v hv
    have := hentry v hv
    exact sat128_of_range _ (by omega) (by omega)
  have hmed : 0 ≤ medianOf (sk.flatten.map (fun v => id (absI v)))
      ∧ medianOf (sk.flatten.map (fun v => id (absI v))) ≤ B := by
    cases hl : sk.flatten.map (fun v => id (absI v)) with
    | nil => exact ⟨by decide, hB⟩
    | cons y ys =>
      have hmem : medianOf (y :: ys) ∈ sk.flatten.map (fun v => id (absI v)) := by
        rw [hl]
        exact medianOf_mem (by simp)
      obtain ⟨v, hv, hveq⟩ := List.mem_map.mp hmem
      have := hentry v hv
      rw [← hveq]
      exact this
  unfold coordinateCap
  rw [hmap]
  have h1 : 0 ≤ medianOf (sk.flatten.map (fun v => id (absI v))) * (capX100 : Int) :=
    Int.mul_nonneg hmed.1 (Int.natCast_nonneg _)
  have h2 : medianOf (sk.flatten.map (fun v => id (absI v))) * (capX100 : Int)
      ≤ B * (capX100 : Int) := Int.mul_le_mul_of_nonneg_right hmed.2 (Int.natCast_nonneg _)
  rw [sat128_of_range _ (by omega) (by omega)]
  rfl

theorem rawNormGo_sat_eq (A B cap : Int) (hB : 0 ≤ B) (hcap : 0 ≤ cap) (hAB : A + B ≤ i128Max) :
    ∀ (agg v : List Int) (t n T : Int), Bounded A agg → Bounded B v →
      -T ≤ t → t ≤ T → -T ≤ n → n ≤ T → T + (v.length : Int) * B ≤ i128Max →
      rawNormGo sat128 cap t n agg v = rawNormGo id cap t n agg v
        ∧ -(T + (v.length : Int) * B) ≤ (rawNormGo id cap t n agg v).1
        ∧ (rawNormGo id cap t n agg v).1 ≤ T + (v.length : Int) * B := by
  intro agg
  induction agg with
  | nil =>
    intro v t n T _ _ h1 h2 _ _ _
    have hpos : 0 ≤ (v.length : Int) * B := Int.mul_nonneg (Int.natCast_nonneg _) hB
    cases v with
    | nil => exact ⟨rfl, by show -(T + _) ≤ t; omega, by show t ≤ T + _; omega⟩
    | cons x xs => exact ⟨rfl, by show -(T + _) ≤ t; omega, by show t ≤ T + _; omega⟩
  | cons a as ih =>
    intro v t n T hagg hv h1 h2 h3 h4 hT
    cases v with
    | nil =>
      refine ⟨rfl, ?_, ?_⟩
      · show -(T + _) ≤ t
        simp only [List.length_nil]
        omega
      · show t ≤ T + _
        simp only [List.length_nil]
        omega
    | cons x xs =>
      rw [bounded_cons] at hagg hv
      have e : ((x :: xs).length : Int) * B = (xs.length : Int) * B + B := by
        rw [List.length_cons, Int.natCast_add_one, Int.add_mul, Int.one_mul]
      have hpos : 0 ≤ (xs.length : Int) * B := Int.mul_nonneg (Int.natCast_nonneg _) hB
      rw [e] at hT ⊢
      have hloo : sat128 (a - x) = a - x := sat128_of_range _ (by omega) (by omega)
      rw [rawNormGo_cons, rawNormGo_id_cons, hloo]
      split
      · obtain ⟨e1, b1, b2⟩ := ih xs t n T hagg.2 hv.2 h1 h2 h3 h4 (by omega)
        exact ⟨e1, by omega, by omega⟩
      · rename_i hne
        have hclip : -B ≤ clampI (-cap) cap x ∧ clampI (-cap) cap x ≤ B := by
          unfold clampI
          split
          · omega
          · split <;> omega
        have habs := absI_cases (clampI (-cap) cap x)
        have hsg : clampI (-cap) cap x * Int.sign (a - x) = clampI (-cap) cap x
            ∨ clampI (-cap) cap x * Int.sign (a - x) = -clampI (-cap) cap x := by
          rcases Int.lt_or_gt_of_ne hne with hlt | hgt
          · rw [Int.sign_eq_neg_one_of_neg hlt, Int.mul_neg_one]
            exact Or.inr rfl
          · rw [Int.sign_eq_one_of_pos hgt, Int.mul_one]
            exact Or.inl rfl
        have hs1 : sat128 (clampI (-cap) cap x * Int.sign (a - x))
            = clampI (-cap) cap x * Int.sign (a - x) :=
          sat128_of_range _ (by omega) (by omega)
        have hs3 : sat128 (absI (clampI (-cap) cap x)) = absI (clampI (-cap) cap x) :=
          sat128_of_range _ (by omega) (by omega)
        rw [hs1, hs3]
        have hs2 : sat128 (t + clampI (-cap) cap x * Int.sign (a - x))
            = t + clampI (-cap) cap x * Int.sign (a - x) :=
          sat128_of_range _ (by omega) (by omega)
        have hs4 : sat128 (n + absI (clampI (-cap) cap x)) = n + absI (clampI (-cap) cap x) :=
          sat128_of_range _ (by omega) (by omega)
        rw [hs2, hs4]
        obtain ⟨e1, b1, b2⟩ := ih xs (t + clampI (-cap) cap x * Int.sign (a - x))
          (n + absI (clampI (-cap) cap x)) (T + B) hagg.2 hv.2
          (by omega) (by omega) (by omega) (by omega) (by omega)
        exact ⟨e1, by omega, by omega⟩

theorem finalScore_sat_eq (scale raw norm : Int) (h1 : -i128Max ≤ raw * 10000)
    (h2 : raw * 10000 ≤ i128Max) :
    finalScore sat128 scale raw norm = finalScore id scale raw norm := by
  unfold finalScore alignmentScale
  rw [sat128_of_range _ h1 h2]
  rfl

/-- **Bridge.** If every opened value lies in `[-B, B]` and

* `(n + 1) · B ≤ i128::MAX` (the aggregate and leave-one-out sums fit),
* `B · cap_multiple_x100 ≤ i128::MAX` (the cap computation fits),
* `dim · B · 10_000 ≤ i128::MAX` (the final scaling fits),

then no saturating operation in `alignment_bps` saturates and the exact model
equals the unbounded model. For orientation: with `n = 64` participants,
`dim = 4096` opened coordinates and cap multiple 400, any `B ≤ 2^90` satisfies
all three. -/
theorem alignment_exact_eq_ideal_of_bounded (sk : List (List Int)) (capX100 : Nat) (B : Int)
    (hB : 0 ≤ B) (hsk : ∀ s ∈ sk, Bounded B s)
    (hagg : ((sk.length : Int) + 1) * B ≤ i128Max)
    (hcap : B * (capX100 : Int) ≤ i128Max)
    (hfin : ((sk.headD []).length : Int) * B * 10000 ≤ i128Max) :
    alignmentBps sk capX100 = alignmentIdeal sk capX100 := by
  unfold alignmentBps alignmentIdeal
  cases hr : rejects sk with
  | true => rw [alignmentWith_eq_nil sat128 sk capX100 hr, alignmentWith_eq_nil id sk capX100 hr]
  | false =>
    have hu := uniform_of_rejects_eq_false hr
    have hnB : 0 ≤ (sk.length : Int) * B := Int.mul_nonneg (Int.natCast_nonneg _) hB
    have hdB : 0 ≤ ((sk.headD []).length : Int) * B := Int.mul_nonneg (Int.natCast_nonneg _) hB
    rw [Int.add_mul, Int.one_mul] at hagg
    have hAgg := aggregate_sat_eq B hB sk (List.replicate (sk.headD []).length 0) 0 (by omega)
      (fun x hx => by rw [List.eq_of_mem_replicate hx]; omega) hsk
    have hAggEq : aggregate sat128 (sk.headD []).length sk = aggregate id (sk.headD []).length sk :=
      hAgg.1
    have hAggB : Bounded ((sk.length : Int) * B) (aggregate id (sk.headD []).length sk) := by
      intro x hx
      have := hAgg.2 x hx
      omega
    have hCap := coordinateCap_sat_eq B hB sk capX100 (by omega) hcap hsk
    have hRN : ∀ w ∈ sk,
        rawNormGo sat128 (coordinateCap id sk capX100) 0 0 (aggregate id (sk.headD []).length sk) w
            = rawNormGo id (coordinateCap id sk capX100) 0 0 (aggregate id (sk.headD []).length sk) w
          ∧ -(((sk.headD []).length : Int) * B)
            ≤ (rawNormGo id (coordinateCap id sk capX100) 0 0
                (aggregate id (sk.headD []).length sk) w).1
          ∧ (rawNormGo id (coordinateCap id sk capX100) 0 0
                (aggregate id (sk.headD []).length sk) w).1
            ≤ ((sk.headD []).length : Int) * B := by
      intro w hw
      have hlen : w.length = (sk.headD []).length := hu.2.2 w hw
      have := rawNormGo_sat_eq ((sk.length : Int) * B) B (coordinateCap id sk capX100) hB
        (by have := coordinateCap_pos id sk capX100; omega) (by omega)
        (aggregate id (sk.headD []).length sk) w 0 0 0 hAggB (hsk w hw)
        (by omega) (by omega) (by omega) (by omega) (by rw [hlen]; omega)
      rw [hlen] at this
      exact ⟨this.1, by omega, by omega⟩
    have hRNs : rawNorms sat128 sk capX100 = rawNorms id sk capX100 := by
      unfold rawNorms
      rw [hCap, hAggEq]
      exact List.map_congr_left (fun w hw => (hRN w hw).1)
    rw [alignmentWith_eq_map sat128 sk capX100 hr, alignmentWith_eq_map id sk capX100 hr]
    apply List.map_congr_left
    intro v hv
    unfold workerScore
    rw [hRNs, hCap, hAggEq, (hRN v hv).1]
    have := hRN v hv
    exact finalScore_sat_eq _ _ _ (by omega) (by omega)

/-- **Item 5 (permutation invariance), exact model, bounded inputs.** Inside
the envelope of the bridge, reordering the cohort reorders the exact scores
and changes none. Outside it this is false
(`break_exact_model_order_dependent_at_i128_boundary`). -/
theorem alignmentBps_perm_of_bounded (capX100 : Nat) (B : Int) {sk sk' : List (List Int)}
    (p : sk.Perm sk') (hB : 0 ≤ B) (hsk : ∀ s ∈ sk, Bounded B s)
    (hagg : ((sk.length : Int) + 1) * B ≤ i128Max)
    (hcap : B * (capX100 : Int) ≤ i128Max)
    (hfin : ((sk.headD []).length : Int) * B * 10000 ≤ i128Max) :
    (alignmentBps sk capX100).Perm (alignmentBps sk' capX100) := by
  cases hr : rejects sk with
  | true =>
    unfold alignmentBps
    rw [alignmentWith_eq_nil sat128 sk capX100 hr,
      alignmentWith_eq_nil sat128 sk' capX100 (by rw [← rejects_perm p]; exact hr)]
  | false =>
    have hu := uniform_of_rejects_eq_false hr
    have hhead : (sk'.headD []).length = (sk.headD []).length :=
      headD_length_of_uniform (uniform_perm hu p)
    rw [alignment_exact_eq_ideal_of_bounded sk capX100 B hB hsk hagg hcap hfin,
      alignment_exact_eq_ideal_of_bounded sk' capX100 B hB
        (fun s hs => hsk s (p.mem_iff.mpr hs)) (by rw [← p.length_eq]; exact hagg) hcap
        (by rw [hhead]; exact hfin)]
    exact alignmentIdeal_perm capX100 p

/-- The orientation figures quoted in the bridge: 64 participants
(`MaxRoundParticipants`, `chain/runtime/src/lib.rs:779`), 4096 opened
coordinates, cap multiple 400 and `B = 2^90` satisfy its three hypotheses. -/
theorem bridge_envelope_example :
    ((64 : Int) + 1) * 2 ^ 90 ≤ i128Max ∧ (2 : Int) ^ 90 * 400 ≤ i128Max
      ∧ (4096 : Int) * 2 ^ 90 * 10000 ≤ i128Max := by
  decide +kernel

/-- **Item 2, cohort level, exact model, bounded inputs.** Inside the envelope
of the bridge (stated for the AMPLIFIED cohort, since amplification is what
consumes headroom), a worker whose sketch opposes its leave-one-out consensus
at a counted coordinate scores at most 9999 in the exact saturating model
after any amplification `c > 0`. -/
theorem amplified_mixed_update_never_full_marks_exact (sk : List (List Int)) (capX100 : Nat)
    (i : Nat) (v : List Int) (c B : Int) (hc : 0 < c) (hv : sk[i]? = some v)
    (hopp : HasOpposed (aggregate id (sk.headD []).length sk) v)
    (hB : 0 ≤ B) (hsk : ∀ s ∈ sk.set i (scaleVec c v), Bounded B s)
    (hagg : (((sk.set i (scaleVec c v)).length : Int) + 1) * B ≤ i128Max)
    (hcap : B * (capX100 : Int) ≤ i128Max)
    (hfin : (((sk.set i (scaleVec c v)).headD []).length : Int) * B * 10000 ≤ i128Max)
    (s : Int) (hs : (alignmentBps (sk.set i (scaleVec c v)) capX100)[i]? = some s) :
    s ≤ 9999 := by
  rw [alignment_exact_eq_ideal_of_bounded _ capX100 B hB hsk hagg hcap hfin] at hs
  exact amplified_mixed_update_never_full_marks sk capX100 i v c hc hv hopp s hs

/-! ## 11. What this file does not cover

* **Reward consequences.** How an alignment score turns into a payout
  (`quality_i`, the performance factor of ADR 0070) is outside this file. The
  break theorems show what scores a cohort can produce, not what they earn.
* **Reachability.** Which cohorts can occur on chain (scheduler, admission,
  dropouts, the four-survivor quorum mentioned in
  `docs/MATH_REVIEW_2026-11-12.md`) is not modelled. The §9 instances at
  cohort size 5 and above are properties of the function. That the scheduler
  produces cohorts of exactly 3 at the current constants was read in the code
  (see `robust_never_runs_at_min_workers_per_shard`), not proved.
* **Sampling.** The opened coordinates are an input. Nothing here models how
  they are derived, how many are opened, or the probability that a poisoned
  coordinate is opened.
* **Knowledge and timing.** Break instances that depend on the honest sketch
  (exact negation, exact copy) do not model commit-before-reveal; the
  "generic direction" and "sign-only" instances need no such knowledge.
* **Saturation regime.** Scaling, negation and permutation theorems hold for
  the exact model only inside the envelope of
  `alignment_exact_eq_ideal_of_bounded`. Outside it only range, zero-update and
  equal-sketch statements are proved; "cannot buy full marks" is not proved
  there.
* **Robust statistic, general theorems.** Only inapplicability below the
  cohort floor and per-coordinate order-independence are proved in general.
  No general theorem bounds what a minority can do at cohort size ≥ 5;
  the positive side is covered by the Rust-test instances alone.
* **Widths.** `cap_multiple_x100`, `tau_x100`, `coord_budget_bps`,
  `mad_floor_bps` and `min_cohort` are natural numbers here, not `u32`/`u16`;
  cohort lengths are unbounded lists (the `as u32` casts are modelled).
-/

end FlchainFormal.Alignment

/-! ## Dependency footprint

General theorems, break theorems, then the Rust-test transcription checks. -/

#print axioms FlchainFormal.Alignment.alignmentBps_range
#print axioms FlchainFormal.Alignment.alignmentBps_zero_update
#print axioms FlchainFormal.Alignment.alignmentBps_equal_sketch_equal_score
#print axioms FlchainFormal.Alignment.mixed_direction_never_full_marks
#print axioms FlchainFormal.Alignment.mixed_update_never_full_marks
#print axioms FlchainFormal.Alignment.amplified_mixed_update_never_full_marks
#print axioms FlchainFormal.Alignment.amplified_mixed_update_never_full_marks_exact
#print axioms FlchainFormal.Alignment.amplification_invariant_unclipped_above_floor
#print axioms FlchainFormal.Alignment.finalScore_scale_invariant
#print axioms FlchainFormal.Alignment.finalScore_below_floor_mono
#print axioms FlchainFormal.Alignment.alignmentIdeal_neg
#print axioms FlchainFormal.Alignment.workerScore_id_perm
#print axioms FlchainFormal.Alignment.alignmentIdeal_perm
#print axioms FlchainFormal.Alignment.alignment_exact_eq_ideal_of_bounded
#print axioms FlchainFormal.Alignment.alignmentBps_perm_of_bounded
#print axioms FlchainFormal.Alignment.isort_eq_of_perm
#print axioms FlchainFormal.Alignment.median3_two_colluders_control
#print axioms FlchainFormal.Alignment.median3_one_worker_bounded
#print axioms FlchainFormal.Alignment.median5_three_colluders_control
#print axioms FlchainFormal.Alignment.median5_two_workers_bounded
#print axioms FlchainFormal.Alignment.median4_two_workers_control_upward
#print axioms FlchainFormal.Alignment.robust_not_applicable_below_min
#print axioms FlchainFormal.Alignment.robust_never_runs_at_min_workers_per_shard
#print axioms FlchainFormal.Alignment.robust_never_runs_below_min_robust_cohort
#print axioms FlchainFormal.Alignment.robust_runs_at_five
#print axioms FlchainFormal.Alignment.coordVerdict_perm
#print axioms FlchainFormal.Alignment.blind_to_unopened_coordinates
#print axioms FlchainFormal.Alignment.break_scaling_below_floor_raises_score
#print axioms FlchainFormal.Alignment.break_scaling_through_cap_raises_score
#print axioms FlchainFormal.Alignment.break_copy_scores_like_original
#print axioms FlchainFormal.Alignment.break_direction_guess_scores_full_marks
#print axioms FlchainFormal.Alignment.break_two_of_three_invert_honest_score
#print axioms FlchainFormal.Alignment.break_two_of_three_generic_direction
#print axioms FlchainFormal.Alignment.break_majority_inflates_floor
#print axioms FlchainFormal.Alignment.break_one_worker_inverts_cohort_of_three
#print axioms FlchainFormal.Alignment.break_one_worker_inverts_cohort_of_five
#print axioms FlchainFormal.Alignment.break_one_unflagged_worker_halves_honest_scores
#print axioms FlchainFormal.Alignment.break_exact_model_order_dependent_at_i128_boundary
#print axioms FlchainFormal.Alignment.break_three_of_five_flag_honest_minority
#print axioms FlchainFormal.Alignment.break_bounded_deviation_unflagged
#print axioms FlchainFormal.Alignment.break_sparse_poison_within_budget_unflagged
#print axioms FlchainFormal.Alignment.break_poison_at_unopened_coordinate
#print axioms FlchainFormal.Alignment.break_robust_not_negation_symmetric
#print axioms FlchainFormal.Alignment.median4_two_workers_not_downward
#print axioms FlchainFormal.Alignment.medianOf_even_is_upper
#print axioms FlchainFormal.Alignment.sat_add_not_associative
#print axioms FlchainFormal.Alignment.rust_amplitude_original
#print axioms FlchainFormal.Alignment.rust_amplitude_amplified
#print axioms FlchainFormal.Alignment.rust_zero_update
#print axioms FlchainFormal.Alignment.rust_ragged_or_empty
#print axioms FlchainFormal.Alignment.rust_free_rider
#print axioms FlchainFormal.Alignment.rust_poisoning
#print axioms FlchainFormal.Alignment.rust_leave_one_out
#print axioms FlchainFormal.Alignment.rust_full_magnitude
#print axioms FlchainFormal.Alignment.rust_enormous_coordinate
#print axioms FlchainFormal.Alignment.rust_saturation_neutral
#print axioms FlchainFormal.Alignment.rust_robust_honest
#print axioms FlchainFormal.Alignment.rust_robust_outlier
#print axioms FlchainFormal.Alignment.rust_robust_within_budget
#print axioms FlchainFormal.Alignment.rust_robust_below_min
#print axioms FlchainFormal.Alignment.rust_robust_identical
#print axioms FlchainFormal.Alignment.rust_robust_small_floor
#print axioms FlchainFormal.Alignment.rust_robust_all_zero
#print axioms FlchainFormal.Alignment.rust_robust_ragged
#print axioms FlchainFormal.Alignment.rust_robust_extreme
#print axioms FlchainFormal.Alignment.rust_robust_budget
#print axioms FlchainFormal.Alignment.negative_quotient_truncates_toward_zero
#print axioms FlchainFormal.Alignment.rust_amplitude_any_factor
#print axioms FlchainFormal.Alignment.diff_alignment_even_cohort
#print axioms FlchainFormal.Alignment.diff_alignment_mixed_six
#print axioms FlchainFormal.Alignment.diff_alignment_mixed_four
#print axioms FlchainFormal.Alignment.diff_alignment_two_workers
#print axioms FlchainFormal.Alignment.diff_robust_mixed_six
#print axioms FlchainFormal.Alignment.diff_robust_two_single_outliers
#print axioms FlchainFormal.Alignment.diff_robust_eight_by_five
