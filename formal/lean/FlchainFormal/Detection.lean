import FlchainFormal.Params

/-!
# PoTT spot-check detection probability and partial cheating

Slice of the FL-PoW audit-economics formalization. Everything is transcribed
from FLChain at commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469`
(runtime spec 52 / FL protocol 13).

Contents

* §1 Selection structure of `audit_step_indices` (three uniform anchors, a
  contiguous three-step window at the first anchor, filler openings).
* §2 Evasion probability of the three uniform anchors (hypergeometric,
  sampling WITHOUT replacement), as cross-multiplied integer arithmetic, with
  a machine-checked count of the underlying sample space.
* §3 Partial-cheating deterrence under the per-commitment collateral
  `K = ceil(lambda * max(C, (1-P) R) / P)`.
* §4 Within-epsilon drift: a model of the audit PREDICATE (not of training
  dynamics) in which a deviating trajectory passes every possible audit.
* §5 Correlation of the two extra openings with the first anchor.

Reading guide for the results. The following theorems are NEGATIVE results;
each proves that a desired security property does not hold:
`misdeclared_cost_break_full`, `misdeclared_cost_break_partial`,
`misdeclared_cost_break_threshold`, `inconclusive_releases_collateral_break`
(conditional), `undetectable_undeterred`, `drift_passes_every_audit`,
`additive_drift_break`, `skip_all_passes_every_audit`,
`prefix_blind_three_anchors`, `prefix_blind_five_draws`,
`position_dependent_detection_break`. Positive theorems state their
assumptions as explicit hypotheses or in the docstring.

Probabilities are never represented as rationals. A probability `a / b` is
carried as the pair `(a, b)` and every comparison is cross-multiplied.
-/

namespace FlchainFormal.Detection

open FlchainFormal.Params

/-! ## §0 Constants not present in `Params.lean` -/

/-- `type MinTrainSteps = ConstU32<50>` (`chain/runtime/src/lib.rs:851`).
Admission rejects `num_steps` below
`max(CurrentDifficultyK, MinTrainSteps, task.min_train_steps)`
(`chain/pallets/fl-pow/src/lib.rs:1770`,
`chain/pallets/fl-pow/src/verification.rs:88`), and
`num_leaves == num_steps` (`verification.rs:211`), so every audited transcript
has at least 50 leaves. -/
def minTrainSteps : Nat := 50

/-- `type MaxTrainSteps = ConstU32<500>` (`chain/runtime/src/lib.rs:852`).
NOT an absolute cap on `k`: admission rejects only
`num_steps > max(MaxTrainSteps, task.min_train_steps)`
(`chain/pallets/fl-pow/src/verification.rs:97`), so a task that declares a
larger `min_train_steps` admits longer transcripts. Theorems below hold for
every `k`; this constant is used only for runtime instances. -/
def maxTrainSteps : Nat := 500

/-- `type EconomicSafetyMarginX100 = ConstU32<300>`, i.e. `lambda = 3`
(`chain/runtime/src/lib.rs:600`). -/
def safetyMarginX100 : Nat := 300

/-- `default_epsilon(scale_log2) = 8.0 * 2^-scale_log2`: the default audit
tolerance is 8 fixed-point quantization units
(`fl/flchain_fl/transcript_audit.py:169-178`). Stated in quantization units.
The docstring there says it is "a starting point, NOT a calibrated value". -/
def defaultEpsilonUnits : Int := 8

/-! ## §1 Selection structure

`audit_step_indices(beacon, num_leaves, count)`
(`chain/pallets/fl-pow/src/lib.rs:215-262`, Python twin
`fl/flchain_fl/pott.py:781-822`) has two phases.

Phase 1 (`lib.rs:219-238`) draws `wanted = min(count, num_leaves)` indices
`value % num_leaves` from a SHA-256 stream and REJECTS repeats
(`if !picked.contains(&index)`, `lib.rs:230`). The draws are therefore
pairwise distinct: sampling is WITHOUT replacement.

Phase 2 (`lib.rs:242-259`) is deterministic in the phase-1 output and is what
this section transcribes. Phase 1 is NOT modelled: the draw list `picked` is an
input, assumed duplicate-free with every entry `< num_leaves`.
-/

/-- `if !selected.contains(&index) { selected.push(index); }`
(`chain/pallets/fl-pow/src/lib.rs:246-248` and `:254-256`). -/
def pushNew (sel : List Nat) (x : Nat) : List Nat :=
  if sel.contains x then sel else sel ++ [x]

/-- The filler loop `for index in picked { if selected.len() == wanted
{ break; } if !selected.contains(&index) { selected.push(index); } }`
(`chain/pallets/fl-pow/src/lib.rs:250-257`). -/
def fill (wanted : Nat) : List Nat → List Nat → List Nat
  | sel, [] => sel
  | sel, x :: xs => if sel.length = wanted then sel else fill wanted (pushNew sel x) xs

/-- `let start = picked[0].min(num_leaves - 3);`
(`chain/pallets/fl-pow/src/lib.rs:244`). Natural subtraction truncates at
zero here; the Rust `u32` subtraction is only reached when `wanted >= 5`,
hence `num_leaves >= 5`, so it cannot underflow (`window_no_underflow`). -/
def windowStart (p0 numLeaves : Nat) : Nat := min p0 (numLeaves - 3)

/-- Phase 2 of `audit_step_indices` (`chain/pallets/fl-pow/src/lib.rs:242-259`),
with the phase-1 draw list `picked` as an input. The final
`picked.sort_unstable()` (`lib.rs:260`) is omitted: every statement below is
about membership and length, which sorting preserves. -/
def auditSelect (numLeaves count : Nat) (picked : List Nat) : List Nat :=
  let wanted := min count numLeaves
  if 5 ≤ wanted then
    let start := windowStart (picked.headD 0) numLeaves
    let sel0 := picked.take (wanted - 2)
    let sel1 := pushNew (pushNew (pushNew sel0 start) (start + 1)) (start + 2)
    fill wanted sel1 picked
  else picked

/-- The predicate behind `audit_rollout_windows`
(`fl/flchain_fl/transcript_audit.py:1822-1828`): `start` is the first step of
a contiguous three-step run inside the selection. The Python returns the
smallest such `start`. -/
def IsRolloutStart (sel : List Nat) (start : Nat) : Prop :=
  start ∈ sel ∧ start + 1 ∈ sel ∧ start + 2 ∈ sel

/-- `audit_rollout_windows` (`fl/flchain_fl/transcript_audit.py:1822-1828`):
the smallest start of a contiguous triple, or `none`. -/
def rolloutWindow (sel : List Nat) : Option Nat :=
  (sel.filter (fun s => sel.contains (s + 1) && sel.contains (s + 2))).min?

/-- Insertion into an ascending list; helper for `sortAsc`. -/
def insertAsc (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys => if x ≤ y then x :: y :: ys else y :: insertAsc x ys

/-- `picked.sort_unstable()` (`chain/pallets/fl-pow/src/lib.rs:260`); Python
`sorted(picked)` (`fl/flchain_fl/pott.py:822`). Only membership and length
preservation are proved (`mem_sortAsc`, `length_sortAsc`), which is all the
theorems below use; ascending order is checked on the golden vectors only. -/
def sortAsc : List Nat → List Nat
  | [] => []
  | x :: xs => insertAsc x (sortAsc xs)

/-- Phase 2 plus the final sort: the value `audit_step_indices` returns for
phase-1 draws `picked` (`chain/pallets/fl-pow/src/lib.rs:242-261`). -/
def auditStepIndices (numLeaves count : Nat) (picked : List Nat) : List Nat :=
  sortAsc (auditSelect numLeaves count picked)

/-! ### List lemmas -/

theorem pushNew_of_mem {l : List Nat} {x : Nat} (h : x ∈ l) : pushNew l x = l := by
  simp [pushNew, h]

theorem pushNew_of_not_mem {l : List Nat} {x : Nat} (h : x ∉ l) :
    pushNew l x = l ++ [x] := by
  simp [pushNew, h]

theorem mem_pushNew {l : List Nat} {x y : Nat} : y ∈ pushNew l x ↔ y ∈ l ∨ y = x := by
  by_cases h : x ∈ l
  · rw [pushNew_of_mem h]
    constructor
    · exact Or.inl
    · intro h'
      cases h' with
      | inl h' => exact h'
      | inr h' => exact h' ▸ h
  · rw [pushNew_of_not_mem h]
    simp

theorem length_pushNew_le (l : List Nat) (x : Nat) :
    (pushNew l x).length ≤ l.length + 1 := by
  by_cases h : x ∈ l
  · rw [pushNew_of_mem h]
    omega
  · rw [pushNew_of_not_mem h]
    simp

theorem nodup_pushNew {l : List Nat} {x : Nat} (h : l.Nodup) : (pushNew l x).Nodup := by
  by_cases hx : x ∈ l
  · rw [pushNew_of_mem hx]
    exact h
  · rw [pushNew_of_not_mem hx, List.nodup_append]
    refine ⟨h, by simp, ?_⟩
    intro a ha b hb
    have hb' : b = x := by simpa using hb
    intro hab
    exact hx (hb' ▸ hab ▸ ha)

theorem fill_of_length_eq {w : Nat} {sel : List Nat} (xs : List Nat)
    (h : sel.length = w) : fill w sel xs = sel := by
  cases xs with
  | nil => rfl
  | cons x xs => simp [fill, h]

theorem subset_fill {w : Nat} {xs sel : List Nat} {y : Nat} (h : y ∈ sel) :
    y ∈ fill w sel xs := by
  induction xs generalizing sel with
  | nil => exact h
  | cons x xs ih =>
    simp only [fill]
    split
    · exact h
    · exact ih (mem_pushNew.mpr (Or.inl h))

theorem mem_fill {w : Nat} {xs sel : List Nat} {y : Nat} (h : y ∈ fill w sel xs) :
    y ∈ sel ∨ y ∈ xs := by
  induction xs generalizing sel with
  | nil => exact Or.inl h
  | cons x xs ih =>
    simp only [fill] at h
    split at h
    · exact Or.inl h
    · cases ih h with
      | inl h' =>
        cases mem_pushNew.mp h' with
        | inl h'' => exact Or.inl h''
        | inr h'' => exact Or.inr (by simp [h''])
      | inr h' => exact Or.inr (by simp [h'])

theorem nodup_fill {w : Nat} {xs sel : List Nat} (h : sel.Nodup) :
    (fill w sel xs).Nodup := by
  induction xs generalizing sel with
  | nil => exact h
  | cons x xs ih =>
    simp only [fill]
    split
    · exact h
    · exact ih (nodup_pushNew h)

theorem length_fill_le {w : Nat} {xs sel : List Nat} (h : sel.length ≤ w) :
    (fill w sel xs).length ≤ w := by
  induction xs generalizing sel with
  | nil => exact h
  | cons x xs ih =>
    simp only [fill]
    split
    · exact h
    · rename_i hne
      have := length_pushNew_le sel x
      exact ih (by omega)

/-- The filler loop either reaches `wanted` or has consumed every draw. -/
theorem fill_complete {w : Nat} {xs sel : List Nat} :
    (fill w sel xs).length = w ∨ ∀ x ∈ xs, x ∈ fill w sel xs := by
  induction xs generalizing sel with
  | nil => exact Or.inr (by simp)
  | cons x xs ih =>
    simp only [fill]
    split
    · rename_i h
      exact Or.inl h
    · cases ih (sel := pushNew sel x) with
      | inl h => exact Or.inl h
      | inr h =>
        refine Or.inr ?_
        intro y hy
        cases List.mem_cons.mp hy with
        | inl hyx => exact subset_fill (mem_pushNew.mpr (Or.inr hyx))
        | inr hyxs => exact h y hyxs

/-- Pigeonhole: a duplicate-free list embedded in `l` is no longer than `l`. -/
theorem length_le_of_nodup_subset (xs : List Nat) :
    ∀ l : List Nat, xs.Nodup → (∀ x ∈ xs, x ∈ l) → xs.length ≤ l.length := by
  induction xs with
  | nil => intro l _ _; simp
  | cons a xs ih =>
    intro l hnd hsub
    have ha : a ∈ l := hsub a (by simp)
    have hnd' := List.nodup_cons.mp hnd
    have hrec := ih (l.erase a) hnd'.2 (fun x hx => by
      have hne : x ≠ a := fun e => hnd'.1 (e ▸ hx)
      exact (List.mem_erase_of_ne hne).mpr (hsub x (by simp [hx])))
    have hl := List.length_erase_of_mem ha
    have hpos := List.length_pos_of_mem ha
    simp only [List.length_cons]
    omega

theorem mem_insertAsc {x y : Nat} {l : List Nat} : y ∈ insertAsc x l ↔ y = x ∨ y ∈ l := by
  induction l with
  | nil => simp [insertAsc]
  | cons z zs ih =>
    simp only [insertAsc]
    split
    · simp
    · simp only [List.mem_cons, ih]
      exact or_left_comm

theorem length_insertAsc (x : Nat) (l : List Nat) :
    (insertAsc x l).length = l.length + 1 := by
  induction l with
  | nil => rfl
  | cons z zs ih =>
    simp only [insertAsc]
    split
    · rfl
    · simp [ih]

/-- Sorting preserves membership, so every membership statement about
`auditSelect` holds verbatim for the sorted value the chain returns. -/
theorem mem_sortAsc {y : Nat} {l : List Nat} : y ∈ sortAsc l ↔ y ∈ l := by
  induction l with
  | nil => simp [sortAsc]
  | cons x xs ih => simp [sortAsc, mem_insertAsc, ih]

theorem length_sortAsc (l : List Nat) : (sortAsc l).length = l.length := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [sortAsc, length_insertAsc, ih]

theorem mem_auditStepIndices {n count y : Nat} {picked : List Nat} :
    y ∈ auditStepIndices n count picked ↔ y ∈ auditSelect n count picked :=
  mem_sortAsc

theorem length_auditStepIndices (n count : Nat) (picked : List Nat) :
    (auditStepIndices n count picked).length = (auditSelect n count picked).length :=
  length_sortAsc _

/-! ### Shape of the five-opening selection -/

/-- Hypotheses on the phase-1 draws for the runtime `count = 5`: at least five
leaves, five pairwise distinct draws, each a valid leaf index. These are
exactly what phase 1 (`lib.rs:219-238`) produces when the SHA-256 stream does
not trip the pathological guard at `lib.rs:235`. -/
structure Draws (n p0 p1 p2 p3 p4 : Nat) : Prop where
  five_le : 5 ≤ n
  nodup : [p0, p1, p2, p3, p4].Nodup
  lt : ∀ x ∈ [p0, p1, p2, p3, p4], x < n

theorem auditSelect_five {n p0 p1 p2 p3 p4 : Nat} (hn : 5 ≤ n) :
    auditSelect n 5 [p0, p1, p2, p3, p4] =
      fill 5 (pushNew (pushNew (pushNew [p0, p1, p2] (windowStart p0 n))
        (windowStart p0 n + 1)) (windowStart p0 n + 2)) [p0, p1, p2, p3, p4] := by
  have hw : min 5 n = 5 := by omega
  simp [auditSelect, hw]

/-- `num_leaves - 3` at `lib.rs:244` is evaluated only under
`wanted >= 5` (`lib.rs:242`), which forces `num_leaves >= 5`. -/
theorem window_no_underflow {n count : Nat} (h : 5 ≤ min count n) : 3 ≤ n := by
  omega

/-- The first anchor always lies inside its own window, and the window lies
inside the transcript. -/
theorem first_anchor_in_window {n p0 : Nat} (hn : 5 ≤ n) (h0 : p0 < n) :
    windowStart p0 n ≤ p0 ∧ p0 ≤ windowStart p0 n + 2 ∧ windowStart p0 n + 2 < n := by
  unfold windowStart
  omega

/-- Every selected index is one of the five draws or one of the three window
positions `start, start+1, start+2` with `start = min(p0, n - 3)`. -/
theorem auditSelect_subset {n p0 p1 p2 p3 p4 x : Nat} (hn : 5 ≤ n)
    (hx : x ∈ auditSelect n 5 [p0, p1, p2, p3, p4]) :
    x ∈ [p0, p1, p2, p3, p4] ∨ (windowStart p0 n ≤ x ∧ x ≤ windowStart p0 n + 2) := by
  rw [auditSelect_five hn] at hx
  cases mem_fill hx with
  | inr h => exact Or.inl h
  | inl h =>
    cases mem_pushNew.mp h with
    | inr h => exact Or.inr (by omega)
    | inl h =>
      cases mem_pushNew.mp h with
      | inr h => exact Or.inr (by omega)
      | inl h =>
        cases mem_pushNew.mp h with
        | inr h => exact Or.inr (by omega)
        | inl h =>
          refine Or.inl ?_
          simp only [List.mem_cons, List.not_mem_nil, or_false] at h ⊢
          omega

/-- The three uniform anchors are always opened (`lib.rs:243`). -/
theorem anchors_selected {n p0 p1 p2 p3 p4 : Nat} (hn : 5 ≤ n) :
    p0 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] ∧
    p1 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] ∧
    p2 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] := by
  rw [auditSelect_five hn]
  have key : ∀ y ∈ [p0, p1, p2], y ∈ fill 5 (pushNew (pushNew (pushNew [p0, p1, p2]
      (windowStart p0 n)) (windowStart p0 n + 1)) (windowStart p0 n + 2))
      [p0, p1, p2, p3, p4] := fun y hy =>
    subset_fill (mem_pushNew.mpr (Or.inl (mem_pushNew.mpr (Or.inl
      (mem_pushNew.mpr (Or.inl hy))))))
  exact ⟨key p0 (by simp), key p1 (by simp), key p2 (by simp)⟩

/-- The contiguous three-step window at `start = min(p0, n - 3)` is always
opened (`lib.rs:244-249`). -/
theorem window_selected {n p0 p1 p2 p3 p4 : Nat} (hn : 5 ≤ n) :
    IsRolloutStart (auditSelect n 5 [p0, p1, p2, p3, p4]) (windowStart p0 n) := by
  rw [auditSelect_five hn]
  refine ⟨subset_fill ?_, subset_fill ?_, subset_fill ?_⟩
  · exact mem_pushNew.mpr (Or.inl (mem_pushNew.mpr (Or.inl
      (mem_pushNew.mpr (Or.inr rfl)))))
  · exact mem_pushNew.mpr (Or.inl (mem_pushNew.mpr (Or.inr rfl)))
  · exact mem_pushNew.mpr (Or.inr rfl)

theorem auditSelect_nodup {n p0 p1 p2 p3 p4 : Nat} (h : Draws n p0 p1 p2 p3 p4) :
    (auditSelect n 5 [p0, p1, p2, p3, p4]).Nodup := by
  rw [auditSelect_five h.five_le]
  have h3 : [p0, p1, p2].Nodup := by
    have := h.nodup
    simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, or_false, not_or,
      List.nodup_nil, and_true, not_false_eq_true] at this ⊢
    exact ⟨⟨this.1.1, this.1.2.1⟩, this.2.1.1⟩
  exact nodup_fill (nodup_pushNew (nodup_pushNew (nodup_pushNew h3)))

/-- Exactly five openings: the disclosure budget is met with equality
(`lib.rs:241`, "so the disclosure budget stays exact"). -/
theorem auditSelect_length {n p0 p1 p2 p3 p4 : Nat} (h : Draws n p0 p1 p2 p3 p4) :
    (auditSelect n 5 [p0, p1, p2, p3, p4]).length = 5 := by
  have hn := h.five_le
  have hw := first_anchor_in_window hn (h.lt p0 (by simp))
  rw [auditSelect_five hn]
  -- Upper bound: the window can add at most two new indices, because the
  -- first anchor is one of its three positions.
  have hA : ([p0, p1, p2] : List Nat).length = 3 := rfl
  have hB := length_pushNew_le [p0, p1, p2] (windowStart p0 n)
  have hC := length_pushNew_le (pushNew [p0, p1, p2] (windowStart p0 n)) (windowStart p0 n + 1)
  have hD := length_pushNew_le
    (pushNew (pushNew [p0, p1, p2] (windowStart p0 n)) (windowStart p0 n + 1))
    (windowStart p0 n + 2)
  have hsel1 : (pushNew (pushNew (pushNew [p0, p1, p2] (windowStart p0 n))
      (windowStart p0 n + 1)) (windowStart p0 n + 2)).length ≤ 5 := by
    have hp0 : p0 ∈ ([p0, p1, p2] : List Nat) := by simp
    by_cases e0 : p0 = windowStart p0 n
    · have : pushNew [p0, p1, p2] (windowStart p0 n) = [p0, p1, p2] :=
        pushNew_of_mem (e0 ▸ hp0)
      rw [this] at hC hD ⊢
      omega
    · by_cases e1 : p0 = windowStart p0 n + 1
      · have hmem : windowStart p0 n + 1 ∈ pushNew [p0, p1, p2] (windowStart p0 n) :=
          mem_pushNew.mpr (Or.inl (e1 ▸ hp0))
        rw [pushNew_of_mem hmem] at hD ⊢
        omega
      · have e2 : p0 = windowStart p0 n + 2 := by omega
        have hmem : windowStart p0 n + 2 ∈ pushNew (pushNew [p0, p1, p2]
            (windowStart p0 n)) (windowStart p0 n + 1) :=
          mem_pushNew.mpr (Or.inl (mem_pushNew.mpr (Or.inl (e2 ▸ hp0))))
        rw [pushNew_of_mem hmem]
        omega
  have hle := length_fill_le (xs := [p0, p1, p2, p3, p4]) hsel1
  -- Lower bound: either the loop stopped at five, or all five distinct draws
  -- are present.
  cases fill_complete (w := 5) (xs := [p0, p1, p2, p3, p4])
      (sel := pushNew (pushNew (pushNew [p0, p1, p2] (windowStart p0 n))
        (windowStart p0 n + 1)) (windowStart p0 n + 2)) with
  | inl h5 => exact h5
  | inr hall =>
    have := length_le_of_nodup_subset [p0, p1, p2, p3, p4] _ h.nodup hall
    simp only [List.length_cons, List.length_nil] at this
    omega

/-- **Headline (§1).** Shape of the runtime five-opening selection: exactly
five distinct valid indices, containing the three uniform anchors and a
contiguous three-step window that starts at `min(p0, n - 3)` and contains the
first anchor. Assumptions: `Draws` (phase-1 output is five distinct valid
indices, `n >= 5`). Code: `chain/pallets/fl-pow/src/lib.rs:215-262`. -/
theorem selection_shape {n p0 p1 p2 p3 p4 : Nat} (h : Draws n p0 p1 p2 p3 p4) :
    (auditSelect n 5 [p0, p1, p2, p3, p4]).length = 5 ∧
    (auditSelect n 5 [p0, p1, p2, p3, p4]).Nodup ∧
    (∀ x ∈ auditSelect n 5 [p0, p1, p2, p3, p4], x < n) ∧
    p0 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] ∧
    p1 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] ∧
    p2 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] ∧
    IsRolloutStart (auditSelect n 5 [p0, p1, p2, p3, p4]) (windowStart p0 n) ∧
    (windowStart p0 n ≤ p0 ∧ p0 ≤ windowStart p0 n + 2) := by
  have hn := h.five_le
  have hw := first_anchor_in_window hn (h.lt p0 (by simp))
  have ha := anchors_selected (p3 := p3) (p4 := p4) (p0 := p0) (p1 := p1) (p2 := p2) hn
  refine ⟨auditSelect_length h, auditSelect_nodup h, ?_, ha.1, ha.2.1, ha.2.2,
    window_selected hn, hw.1, hw.2.1⟩
  intro x hx
  cases auditSelect_subset hn hx with
  | inl hmem => exact h.lt x hmem
  | inr hwin => omega

/-- The audit always finds a rollout window in a five-opening selection, so
the branch `chain selection lacks a rollout window`
(`fl/flchain_fl/transcript_audit.py:965-968`) is unreachable for honest
chain output. -/
theorem rollout_window_exists {n p0 p1 p2 p3 p4 : Nat} (h : Draws n p0 p1 p2 p3 p4) :
    ∃ s, IsRolloutStart (auditSelect n 5 [p0, p1, p2, p3, p4]) s :=
  ⟨windowStart p0 n, window_selected h.five_le⟩

/-- **Small transcripts.** With fewer than five leaves, phase 2 is skipped
(`lib.rs:242`): the selection is the raw draw list (which, being `num_leaves`
distinct indices below `num_leaves`, is the whole transcript). No window is
added, and the Python rollout replay is also skipped because it is gated on
`len(expected_steps) >= 5` (`transcript_audit.py:963`). Not reachable on the
runtime, where `num_leaves >= MinTrainSteps = 50`. -/
theorem auditSelect_small {n count : Nat} (picked : List Nat) (h : n < 5) :
    auditSelect n count picked = picked := by
  have : ¬ 5 ≤ min count n := by omega
  simp [auditSelect, this]

/-- The runtime keeps `count - 2 = 3` uniform anchors (`lib.rs:243`). -/
example : auditedStepsPerRound - 2 = uniformAnchors := by decide

/-- Runtime instance of `selection_shape`: `num_leaves = 50`, draws
`[7, 49, 20, 3, 31]`. The hypotheses are satisfiable. -/
example : Draws 50 7 49 20 3 31 := ⟨by decide, by decide, by decide⟩

example : (auditSelect 50 5 [7, 49, 20, 3, 31]).length = 5 :=
  (selection_shape (⟨by decide, by decide, by decide⟩ : Draws 50 7 49 20 3 31)).1

/-- Concrete output: anchors `7, 49, 20` plus the window neighbours `8, 9`. -/
example : auditSelect 50 5 [7, 49, 20, 3, 31] = [7, 49, 20, 8, 9] := by decide

/-- Clamped window: first anchor `49` at the end of a 50-leaf transcript opens
`47, 48, 49`. -/
example : auditSelect 50 5 [49, 10, 20, 3, 31] = [49, 10, 20, 47, 48] := by decide

/-- Filler: when the window overlaps another anchor (`8`), the next raw draw
(`3`) fills the freed slot. -/
example : auditSelect 50 5 [7, 8, 20, 3, 31] = [7, 8, 20, 9, 3] := by decide

/-- The replayed window need not start at the first anchor: with draws
`[10, 9, 30, ..]` the Python `audit_rollout_windows` returns the smallest
start `9`, not `10`. It is still a contiguous opened triple. -/
example : rolloutWindow (auditSelect 50 5 [10, 9, 30, 40, 41]) = some 9 := by decide

/-- Cross-language golden vectors
(`chain/pallets/fl-pow/src/tests.rs:3788-3791`, `:4959-4966`). The phase-1
draws were recomputed outside Lean from the SHA-256 stream for beacons
`[0x01; 32]`, `[0xab; 32]` and `[0x00; 32]`; phase 2 and the sort are
evaluated here and reproduce the vectors the Rust tests assert. -/
example : auditStepIndices 50 5 [34, 20, 23, 48, 28] = [20, 23, 34, 35, 36] ∧
    auditStepIndices 500 5 [192, 358, 479, 224, 398] = [192, 193, 194, 358, 479] ∧
    auditStepIndices 7 5 [0, 1, 2, 5, 4] = [0, 1, 2, 4, 5] := by decide

/-! ## §2 Evasion probability of the three uniform anchors

A worker fabricated a set `F` of `j` of its `k` committed steps. Counting
only the three uniform anchors `p0, p1, p2` (a lower bound on detection by
`anchors_selected`), the worker evades iff no anchor lands in `F`.

Because phase 1 rejects repeats (`lib.rs:230`), the anchor triple is an
ordered triple of pairwise distinct indices. Under the assumption that the
SHA-256 stream is uniform, it is uniform over such triples, so

  `P(evade) = (k-j)(k-j-1)(k-j-2) / (k(k-1)(k-2))`.

This is the WITHOUT-replacement (hypergeometric) form, not `((k-j)/k)^3`.
`evadeTriples_eq` below machine-checks the count.
-/

/-- Number of indices `i < m` with `P i`. -/
def cnt (P : Nat → Bool) : Nat → Nat
  | 0 => 0
  | m + 1 => cnt P m + (if P m then 1 else 0)

/-- `sum_{i < m} f i`. -/
def sumTo (f : Nat → Nat) : Nat → Nat
  | 0 => 0
  | m + 1 => sumTo f m + f m

/-- Number of ordered triples `(a, b, c)` of pairwise distinct indices below
`k` none of which is in the fabricated set `F`. This is the evasion event of
the three anchors drawn at `chain/pallets/fl-pow/src/lib.rs:222-238`
(distinct by the rejection at `:230`) and kept at `:243`. -/
def evadeTriples (F : Nat → Bool) (k : Nat) : Nat :=
  sumTo (fun a => if !F a then
    sumTo (fun b => if (!F b && b != a) then
      cnt (fun c => (!F c && c != a) && c != b) k else 0) k else 0) k

/-- Numerator of the three-anchor evasion probability for `j` fabricated
steps out of `k`: the falling product `(k-j)(k-j-1)(k-j-2)` (truncated
subtraction, so it is `0` once fewer than three honest steps remain). -/
def evadeNum (k j : Nat) : Nat := (k - j) * ((k - j - 1) * (k - j - 2))

/-- Denominator: the number of ordered distinct triples, `k(k-1)(k-2)`. -/
def evadeDen (k : Nat) : Nat := k * ((k - 1) * (k - 2))

theorem sumTo_indicator (P : Nat → Bool) (c : Nat) (f : Nat → Nat) (m : Nat)
    (h : ∀ a, a < m → f a = if P a then c else 0) : sumTo f m = cnt P m * c := by
  induction m with
  | zero => simp [sumTo, cnt]
  | succ m ih =>
    simp only [sumTo, cnt]
    rw [ih (fun a ha => h a (by omega)), h m (by omega)]
    cases P m <;> simp [Nat.add_mul]

theorem cnt_not (F : Nat → Bool) (m : Nat) : cnt (fun a => !F a) m + cnt F m = m := by
  induction m with
  | zero => simp [cnt]
  | succ m ih =>
    simp only [cnt]
    by_cases h : F m = true
    · simp [h]
      omega
    · simp [h]
      omega

/-- Removing one satisfying index `a` lowers the count by one iff `a` is in
range. -/
theorem cnt_remove (P : Nat → Bool) (a : Nat) (hPa : P a = true) (m : Nat) :
    cnt (fun b => P b && b != a) m + (if a < m then 1 else 0) = cnt P m := by
  induction m with
  | zero => simp [cnt]
  | succ m ih =>
    simp only [cnt]
    by_cases hm : m = a
    · subst hm
      simp [hPa] at ih ⊢
      omega
    · have hne : (m != a) = true := by simp [hm]
      simp only [hne, Bool.and_true]
      by_cases h1 : a < m
      · have h2 : a < m + 1 := by omega
        simp [h1, h2] at ih ⊢
        omega
      · have h2 : ¬ a < m + 1 := by omega
        simp [h1, h2] at ih ⊢
        omega

/-- **Headline (§2, counting).** For ANY fabricated set `F` (not only a
prefix), the number of ordered triples of pairwise distinct indices below `k`
that avoid `F` is `(k-j)(k-j-1)(k-j-2)` with `j = |F ∩ [0,k)|`. -/
theorem evadeTriples_eq (F : Nat → Bool) (k : Nat) :
    evadeTriples F k = evadeNum k (cnt F k) := by
  have hj := cnt_not F k
  unfold evadeTriples evadeNum
  rw [sumTo_indicator (fun a => !F a) ((k - cnt F k - 1) * (k - cnt F k - 2)) _ k]
  · congr 1
    omega
  · intro a ha
    cases hFa : F a with
    | true => simp
    | false =>
      simp only [Bool.not_false, ite_true]
      have hrem := cnt_remove (fun b => !F b) a (by simp [hFa]) k
      simp only [ha, ite_true] at hrem
      rw [sumTo_indicator (fun b => !F b && b != a) (k - cnt F k - 2) _ k]
      · congr 1
        omega
      · intro b hb
        cases hPb : (!F b && b != a) with
        | false => simp
        | true =>
          simp only [ite_true]
          have hrem2 := cnt_remove (fun c => !F c && c != a) b hPb k
          simp only [hb, ite_true] at hrem2
          omega

theorem cnt_false (m : Nat) : cnt (fun _ => false) m = 0 := by
  induction m with
  | zero => rfl
  | succ m ih => simp [cnt, ih]

/-- The sample space: `k(k-1)(k-2)` ordered distinct triples. -/
theorem allTriples_eq (k : Nat) : evadeTriples (fun _ => false) k = evadeDen k := by
  rw [evadeTriples_eq, cnt_false]
  simp [evadeNum, evadeDen]

/-- Sanity check of the count by direct evaluation: 8 steps, steps 0 and 5
fabricated, `6 * 5 * 4 = 120` evading triples out of `8 * 7 * 6 = 336`. -/
example : evadeTriples (fun i => i == 0 || i == 5) 8 = 120 ∧
    evadeTriples (fun _ => false) 8 = 336 := by decide

/-! ### Properties of the formula -/

/-- No fabrication, no detection: evasion probability is exactly 1. -/
theorem evade_zero (k : Nat) : evadeNum k 0 = evadeDen k := by
  simp [evadeNum, evadeDen]

/-- Evasion never exceeds 1. -/
theorem evadeNum_le_den (k j : Nat) : evadeNum k j ≤ evadeDen k := by
  unfold evadeNum evadeDen
  exact Nat.mul_le_mul (by omega) (Nat.mul_le_mul (by omega) (by omega))

/-- **Headline (§2, monotonicity).** Fabricating more steps never raises the
evasion probability. -/
theorem evade_antitone {k j j' : Nat} (h : j ≤ j') : evadeNum k j' ≤ evadeNum k j := by
  unfold evadeNum
  exact Nat.mul_le_mul (by omega) (Nat.mul_le_mul (by omega) (by omega))

/-- Strictly: while at least three honest steps remain, every additional
fabricated step strictly lowers the evasion probability. -/
theorem evade_strict_anti {k j j' : Nat} (h : j < j') (hk : j + 3 ≤ k) :
    evadeNum k j' < evadeNum k j := by
  unfold evadeNum
  exact Nat.mul_lt_mul_of_lt_of_le (by omega) (Nat.mul_le_mul (by omega) (by omega))
    (Nat.mul_pos (by omega) (by omega))

/-- **Headline (§2, boundary).** Evasion is impossible exactly when fewer than
three honest steps remain, i.e. `j >= k - 2`. In particular a worker that
leaves three honest steps still evades the anchors with positive probability. -/
theorem evade_eq_zero_iff (k j : Nat) : evadeNum k j = 0 ↔ k < j + 3 := by
  unfold evadeNum
  constructor
  · intro h
    cases Nat.mul_eq_zero.mp h with
    | inl h => omega
    | inr h =>
      cases Nat.mul_eq_zero.mp h with
      | inl h => omega
      | inr h => omega
  · intro h
    by_cases h0 : k - j = 0
    · simp [h0]
    · by_cases h1 : k - j - 1 = 0
      · simp [h1]
      · have h2 : k - j - 2 = 0 := by omega
        simp [h2]

/-- One anchor alone already detects with probability `j/k`, so the three
anchors detect with probability at least `j/k`:
`j * den <= k * (den - num)`. -/
theorem detect_ge_linear {k j : Nat} (hj : j ≤ k) :
    j * evadeDen k ≤ k * (evadeDen k - evadeNum k j) := by
  have hstep : k * evadeNum k j ≤ (k - j) * evadeDen k := by
    unfold evadeNum evadeDen
    have h1 : (k - j - 1) * (k - j - 2) ≤ (k - 1) * (k - 2) :=
      Nat.mul_le_mul (by omega) (by omega)
    calc k * ((k - j) * ((k - j - 1) * (k - j - 2)))
        ≤ k * ((k - j) * ((k - 1) * (k - 2))) :=
          Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ h1)
      _ = (k - j) * (k * ((k - 1) * (k - 2))) := by ac_rfl
  have hsplit : (k - j) * evadeDen k + j * evadeDen k = k * evadeDen k := by
    rw [← Nat.add_mul]
    congr 1
    omega
  have hle := evadeNum_le_den k j
  have hdist : k * (evadeDen k - evadeNum k j) = k * evadeDen k - k * evadeNum k j :=
    Nat.mul_sub k _ _
  omega

/-- A single fabricated step is caught by the three anchors with probability
exactly `3/k`. -/
theorem detect_one_step {k : Nat} (hk : 3 ≤ k) :
    k * (evadeDen k - evadeNum k 1) = 3 * evadeDen k := by
  obtain ⟨m, rfl⟩ : ∃ m, k = m + 3 := ⟨k - 3, by omega⟩
  unfold evadeDen evadeNum
  have e1 : m + 3 - 1 = m + 2 := by omega
  have e2 : m + 3 - 2 = m + 1 := by omega
  have e3 : m + 2 - 1 = m + 1 := by omega
  have e4 : m + 2 - 2 = m := by omega
  rw [e1, e2, e3, e4]
  have hx : (m + 3) * ((m + 2) * (m + 1)) - (m + 2) * ((m + 1) * m)
      = 3 * ((m + 2) * (m + 1)) := by
    have : (m + 2) * ((m + 1) * m) = m * ((m + 2) * (m + 1)) := by ac_rfl
    rw [this, ← Nat.sub_mul]
    congr 1
    omega
  rw [hx]
  ac_rfl

/-- The documented with-replacement figure `((k-j)/k)^3` (project `CLAUDE.md`,
"evades all m probes with probability ((k-j)/k)^m") is an UPPER bound on the
true without-replacement evasion probability: the code detects at least as
well as that sentence says. -/
theorem evade_le_with_replacement {k j : Nat} (hj : j ≤ k) :
    evadeNum k j * (k * (k * k)) ≤ ((k - j) * ((k - j) * (k - j))) * evadeDen k := by
  have aux : ∀ a t : Nat, a ≤ k → (a - t) * k ≤ a * (k - t) := by
    intro a t hak
    by_cases hta : t ≤ a
    · have h1 : (a - t) * k = a * k - t * k := Nat.sub_mul a t k
      have h2 : a * (k - t) = a * k - a * t := Nat.mul_sub a k t
      have h3 : a * t ≤ t * k := by
        rw [Nat.mul_comm a t]
        exact Nat.mul_le_mul_left t hak
      omega
    · have : a - t = 0 := by omega
      simp [this]
  have h1 := aux (k - j) 1 (by omega)
  have h2 := aux (k - j) 2 (by omega)
  unfold evadeNum evadeDen
  calc (k - j) * ((k - j - 1) * (k - j - 2)) * (k * (k * k))
      = ((k - j) * k) * (((k - j - 1) * k) * ((k - j - 2) * k)) := by ac_rfl
    _ ≤ ((k - j) * k) * (((k - j) * (k - 1)) * ((k - j) * (k - 2))) :=
        Nat.mul_le_mul_left _ (Nat.mul_le_mul h1 h2)
    _ = (k - j) * ((k - j) * (k - j)) * (k * ((k - 1) * (k - 2))) := by ac_rfl

/-! ### Concrete numbers at the runtime step bounds

`decide`-checked brackets on `evadeNum / evadeDen`, in parts per thousand.
-/

/-- `k = 50`, `j = 1`: evasion is exactly `0.94` (detection `3/50`). -/
example : 100 * evadeNum 50 1 = 94 * evadeDen 50 := by decide

/-- `k = 50`, `j = k/10 = 5`: evasion in `[0.723, 0.724]`. -/
example : 723 * evadeDen 50 ≤ 1000 * evadeNum 50 5 ∧
    1000 * evadeNum 50 5 ≤ 724 * evadeDen 50 := by decide

/-- `k = 50`, `j = k/2 = 25`: evasion in `[0.117, 0.118]`. -/
example : 117 * evadeDen 50 ≤ 1000 * evadeNum 50 25 ∧
    1000 * evadeNum 50 25 ≤ 118 * evadeDen 50 := by decide

/-- `k = 500`, `j = 1`: evasion is exactly `0.994` (detection `3/500`). -/
example : 1000 * evadeNum 500 1 = 994 * evadeDen 500 := by decide

/-- `k = 500`, `j = k/10 = 50`: evasion in `[0.728, 0.729]`. -/
example : 728 * evadeDen 500 ≤ 1000 * evadeNum 500 50 ∧
    1000 * evadeNum 500 50 ≤ 729 * evadeDen 500 := by decide

/-- `k = 500`, `j = k/2 = 250`: evasion in `[0.124, 0.125]`. -/
example : 124 * evadeDen 500 ≤ 1000 * evadeNum 500 250 ∧
    1000 * evadeNum 500 250 ≤ 125 * evadeDen 500 := by decide

/-- Boundary at the runtime bounds: leaving three honest steps still evades
with positive probability; leaving two cannot. -/
example : evadeNum 50 47 = 6 ∧ evadeNum 50 48 = 0 ∧
    evadeNum 500 497 = 6 ∧ evadeNum 500 498 = 0 := by decide

/-- Runtime instances of the general properties. -/
example : evadeNum 500 250 ≤ evadeNum 500 50 := evade_antitone (by decide)
example : evadeNum 500 51 < evadeNum 500 50 := evade_strict_anti (by decide) (by decide)
example : 25 * evadeDen 50 ≤ 50 * (evadeDen 50 - evadeNum 50 25) :=
  detect_ge_linear (by decide)
example : 500 * (evadeDen 500 - evadeNum 500 1) = 3 * evadeDen 500 :=
  detect_one_step (by decide)
example : evadeNum 500 50 * (500 * (500 * 500))
    ≤ ((500 - 50) * ((500 - 50) * (500 - 50))) * evadeDen 500 :=
  evade_le_with_replacement (by decide)

/-- Runtime instance of the count: 50 steps, the first 5 fabricated, `85140`
evading anchor triples out of `117600`. -/
example : evadeTriples (fun i => decide (i < 5)) 50 = 85140 ∧
    evadeTriples (fun _ => false) 50 = 117600 := by
  rw [evadeTriples_eq, allTriples_eq]
  decide
example : evadeNum 50 0 = evadeDen 50 := evade_zero 50
example : evadeNum 500 498 = 0 := (evade_eq_zero_iff 500 498).mpr (by decide)

/-! ## §3 Partial-cheating deterrence

### Payoff model (stated, not derived from the code)

Per commitment, with `C` the cost of honestly running all `k` steps, `R` the
reward, `P = pBps / 10000` the audit probability:

* honest worker: payoff `R - C`; an audit passes (no false positives assumed);
* worker that fabricates `j` of `k` steps: saves `C * j / k` of compute. With
  probability `P * d` (selected AND detected, `d = dNum / dDen`) it forfeits
  the collateral `K`, the reward `R` is withheld and it may additionally lose
  a bond slash `S >= 0`; total loss `L = K + R + S`. Otherwise it is paid `R`
  exactly like an honest worker (the reward is paid regardless when not
  caught).

So `payoff(cheat) - payoff(honest) = C * j / k - P * d * L`, and skipping is
deterred iff `P * d * L >= C * j / k`. Cross-multiplied:
`10000 * dDen * (C * j) <= pBps * dNum * L * k`.

Assumptions of this model, each of which a theorem below shows to be
load-bearing or leaves open:

* A1 every fabricated step is DETECTABLY invalid when opened (fails §4);
* A2 `C` is the worker's true cost, and savings are linear in `j`
  (`misdeclared_cost_*` breaks);
* A3 a selected audit is effective: honest committee, reveal available, and a
  conclusive verdict (not modelled; `INCONCLUSIVE` releases `K`);
* A4 the worker is risk-neutral and the three anchors are uniform over
  distinct triples and unknown at commit time.
-/

/-- `commitment_collateral`
(`chain/pallets/task-registry/src/lib.rs:2221-2235`):
`numerator = lambdaX100 * max(C * 10000, R * (10000 - P))`,
`denominator = P * 100`,
`amount = (numerator + denominator - 1) / denominator`. The checked-arithmetic
overflow paths and the `probability == 0 || > 10000` early return are not
modelled; callers below assume `0 < pBps`. -/
def collateral (lamX100 pBps cost reward : Nat) : Nat :=
  (lamX100 * max (cost * 10000) (reward * (10000 - pBps)) + (pBps * 100 - 1)) / (pBps * 100)

/-- The deterrence inequality of the payoff model above:
`P * (dNum/dDen) * L >= C * j / k`, cross-multiplied. -/
def Deterred (pBps dNum dDen loss cost j k : Nat) : Prop :=
  10000 * dDen * (cost * j) ≤ pBps * dNum * loss * k

instance (pBps dNum dDen loss cost j k : Nat) :
    Decidable (Deterred pBps dNum dDen loss cost j k) := by
  unfold Deterred
  infer_instance

/-- Deterrence is monotone in the detection probability: an audit that detects
at least as often as the three anchors inherits every deterrence result below.
The real five-opening audit does, because the anchors are always among the
opened steps (`anchors_selected`). -/
theorem Deterred.mono_detect {pBps dNum dNum' dDen loss cost j k : Nat} (h : dNum ≤ dNum')
    (hd : Deterred pBps dNum dDen loss cost j k) : Deterred pBps dNum' dDen loss cost j k := by
  unfold Deterred at *
  exact Nat.le_trans hd
    (Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ (Nat.mul_le_mul_left _ h)))

/-- The ceiling division delivers the documented guarantee
`P * K >= lambda * max(C, (1-P) R)`
(`chain/pallets/task-registry/src/lib.rs:2215-2216`). -/
theorem collateral_spec {lamX100 pBps cost reward : Nat} (hp : 0 < pBps) :
    lamX100 * max (cost * 10000) (reward * (10000 - pBps))
      ≤ collateral lamX100 pBps cost reward * (pBps * 100) := by
  unfold collateral
  have hd : 0 < pBps * 100 := by omega
  have h1 := Nat.div_add_mod
    (lamX100 * max (cost * 10000) (reward * (10000 - pBps)) + (pBps * 100 - 1)) (pBps * 100)
  have h2 := Nat.mod_lt
    (lamX100 * max (cost * 10000) (reward * (10000 - pBps)) + (pBps * 100 - 1)) hd
  have h3 := Nat.mul_comm (pBps * 100)
    ((lamX100 * max (cost * 10000) (reward * (10000 - pBps)) + (pBps * 100 - 1)) / (pBps * 100))
  omega

/-- Closed form at the runtime constants (`lambda = 3`, `P = 25%`, `R = 100`):
`K = max(12 * C, 900)`. Matches "900 at C=0, 1500 at C=125"
(`docs/OPEN_ISSUES_2026-11-12.md` §1). -/
theorem collateral_runtime (cost : Nat) :
    collateral safetyMarginX100 auditProbabilityBps cost baseRewardPerCommitment
      = max (12 * cost) 900 := by
  simp only [collateral, safetyMarginX100, auditProbabilityBps, baseRewardPerCommitment]
  omega

example : collateral safetyMarginX100 auditProbabilityBps 0 baseRewardPerCommitment = 900 ∧
    collateral safetyMarginX100 auditProbabilityBps 125 baseRewardPerCommitment = 1500 := by
  decide

/-- **Headline (§3, positive).** Under the payoff model and assumptions
A1-A4, the per-commitment collateral deters EVERY partial skip `j <= k`, not
only full fabrication, as soon as `lambda >= 1`: counting only the three
uniform anchors, expected loss is at least the compute saved. The bond slash
`S` and the withheld reward only add slack.

Reason: one uniform anchor already detects with probability `j/k`, the same
fraction as the compute saved, and `P * K >= lambda * C >= C`.

For `k < 3` the statement is `0 <= 0` (`evadeDen k = 0`: three distinct
anchors do not exist); the runtime has `k >= 50`. -/
theorem partial_cheating_deterred {lamX100 pBps cost reward slash k j : Nat}
    (hj : j ≤ k) (hlam : 100 ≤ lamX100) (hp : 0 < pBps) :
    Deterred pBps (evadeDen k - evadeNum k j) (evadeDen k)
      (collateral lamX100 pBps cost reward + reward + slash) cost j k := by
  unfold Deterred
  have h1 := detect_ge_linear hj
  have h2 : lamX100 * (cost * 10000) ≤ collateral lamX100 pBps cost reward * (pBps * 100) :=
    Nat.le_trans (Nat.mul_le_mul_left _ (Nat.le_max_left _ _)) (collateral_spec hp)
  have h3 : 100 * (cost * 10000) ≤ 100 * (collateral lamX100 pBps cost reward * pBps) := by
    have e : collateral lamX100 pBps cost reward * (pBps * 100)
        = 100 * (collateral lamX100 pBps cost reward * pBps) := by ac_rfl
    rw [← e]
    exact Nat.le_trans (Nat.mul_le_mul_right _ hlam) h2
  have h4 : cost * 10000 ≤ collateral lamX100 pBps cost reward * pBps :=
    Nat.le_of_mul_le_mul_left h3 (by decide)
  calc 10000 * evadeDen k * (cost * j)
      = (cost * 10000) * (j * evadeDen k) := by ac_rfl
    _ ≤ (collateral lamX100 pBps cost reward * pBps)
          * (k * (evadeDen k - evadeNum k j)) := Nat.mul_le_mul h4 h1
    _ ≤ ((collateral lamX100 pBps cost reward + reward + slash) * pBps)
          * (k * (evadeDen k - evadeNum k j)) :=
        Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ (by omega))
    _ = pBps * (evadeDen k - evadeNum k j)
          * (collateral lamX100 pBps cost reward + reward + slash) * k := by ac_rfl

/-- The same result with its safety margin made explicit: the expected
collateral loss alone is at least `lambda` times the compute saved, for every
`j`. -/
theorem partial_cheating_margin {lamX100 pBps cost reward k j : Nat}
    (hj : j ≤ k) (hp : 0 < pBps) :
    lamX100 * (10000 * evadeDen k * (cost * j))
      ≤ 100 * (pBps * (evadeDen k - evadeNum k j) * collateral lamX100 pBps cost reward * k) := by
  have h1 := detect_ge_linear hj
  have h2 : lamX100 * (cost * 10000) ≤ collateral lamX100 pBps cost reward * (pBps * 100) :=
    Nat.le_trans (Nat.mul_le_mul_left _ (Nat.le_max_left _ _)) (collateral_spec hp)
  calc lamX100 * (10000 * evadeDen k * (cost * j))
      = (lamX100 * (cost * 10000)) * (j * evadeDen k) := by ac_rfl
    _ ≤ (collateral lamX100 pBps cost reward * (pBps * 100))
          * (k * (evadeDen k - evadeNum k j)) := Nat.mul_le_mul h2 h1
    _ = 100 * (pBps * (evadeDen k - evadeNum k j)
          * collateral lamX100 pBps cost reward * k) := by ac_rfl

/-- Runtime instance: every `j` from 0 to 500 of a 500-step round is deterred
at `lambda = 3`, `P = 25%`, `R = 100`, any declared cost and any slash. -/
example (cost slash j : Nat) (hj : j ≤ maxTrainSteps) :
    Deterred auditProbabilityBps (evadeDen maxTrainSteps - evadeNum maxTrainSteps j)
      (evadeDen maxTrainSteps)
      (collateral safetyMarginX100 auditProbabilityBps cost baseRewardPerCommitment
        + baseRewardPerCommitment + slash) cost j maxTrainSteps :=
  partial_cheating_deterred hj (by decide) (by decide)

/-- Runtime instance of the margin: expected collateral loss is at least
`lambda = 3` times the compute saved, for every `j` of a 50-step round. -/
example (cost j : Nat) (hj : j ≤ minTrainSteps) :
    safetyMarginX100 * (10000 * evadeDen minTrainSteps * (cost * j))
      ≤ 100 * (auditProbabilityBps * (evadeDen minTrainSteps - evadeNum minTrainSteps j)
          * collateral safetyMarginX100 auditProbabilityBps cost baseRewardPerCommitment
          * minTrainSteps) :=
  partial_cheating_margin hj (by decide)

/-- Runtime instance of `collateral_spec` at `C = 125`. -/
example : safetyMarginX100
      * max (125 * 10000) (baseRewardPerCommitment * (10000 - auditProbabilityBps))
    ≤ collateral safetyMarginX100 auditProbabilityBps 125 baseRewardPerCommitment
      * (auditProbabilityBps * 100) :=
  collateral_spec (by decide)

/-- **Headline (§3, threshold form).** Let `trueCost` be the worker's real
cost and `loss` whatever it forfeits when caught. If skipping ANY `j >= 1`
steps is strictly profitable against the three anchors, then full fabrication
is strictly profitable too (`pBps * loss < 10000 * trueCost`, i.e.
`trueCost > P * loss`). Full fabrication is therefore the binding case: it is
the cheapest deviation per unit of compute saved to deter. -/
theorem profitable_partial_imp_full {pBps loss trueCost k j : Nat}
    (hj : j ≤ k)
    (hprofit : ¬ Deterred pBps (evadeDen k - evadeNum k j) (evadeDen k) loss trueCost j k) :
    pBps * loss < 10000 * trueCost := by
  unfold Deterred at hprofit
  apply Nat.lt_of_not_le
  intro hfull
  apply hprofit
  have h1 := detect_ge_linear hj
  calc 10000 * evadeDen k * (trueCost * j)
      = (10000 * trueCost) * (j * evadeDen k) := by ac_rfl
    _ ≤ (pBps * loss) * (k * (evadeDen k - evadeNum k j)) := Nat.mul_le_mul hfull h1
    _ = pBps * (evadeDen k - evadeNum k j) * loss * k := by ac_rfl

/-- At `j = k` detection is certain (given selection) and the deterrence
inequality reduces to `trueCost <= P * loss`. -/
theorem full_fabrication_deterred_iff {pBps loss trueCost k : Nat} (hk : 3 ≤ k) :
    Deterred pBps (evadeDen k - evadeNum k k) (evadeDen k) loss trueCost k k
      ↔ 10000 * trueCost ≤ pBps * loss := by
  have hnum : evadeNum k k = 0 := (evade_eq_zero_iff k k).mpr (by omega)
  have hden : 0 < evadeDen k := by
    unfold evadeDen
    exact Nat.mul_pos (by omega) (Nat.mul_pos (by omega) (by omega))
  have hpos : 0 < evadeDen k * k := Nat.mul_pos hden (by omega)
  unfold Deterred
  rw [hnum, Nat.sub_zero]
  have e1 : 10000 * evadeDen k * (trueCost * k) = (10000 * trueCost) * (evadeDen k * k) := by
    ac_rfl
  have e2 : pBps * evadeDen k * loss * k = (pBps * loss) * (evadeDen k * k) := by ac_rfl
  rw [e1, e2]
  exact ⟨fun h => Nat.le_of_mul_le_mul_right h hpos, fun h => Nat.mul_le_mul_right _ h⟩

/-- **Break (§3, assumption A2).** Runtime constants, `k = 50`. The task
creator declares `C = 100`, so `K = 1200`; add `R = 100` and a first-offence
slash of 10% of the minimum bond (`S = 1500`), total loss `2800`. A worker
whose TRUE cost is `701` or more finds full fabrication strictly profitable:
`P * loss = 700 < 701`. Nothing on chain measures `C`
(`docs/OPEN_ISSUES_2026-11-12.md` §3). -/
theorem misdeclared_cost_break_full :
    collateral safetyMarginX100 auditProbabilityBps 100 baseRewardPerCommitment = 1200 ∧
    ¬ Deterred auditProbabilityBps (evadeDen 50 - evadeNum 50 50) (evadeDen 50)
      (1200 + baseRewardPerCommitment + 1500) 701 50 50 := by
  decide

/-- **Break (§3, assumption A2, partial).** Same setting, true cost `1300`:
skipping exactly half the steps (`j = 25` of `k = 50`) is strictly profitable
even though half the transcript is genuine. -/
theorem misdeclared_cost_break_partial :
    ¬ Deterred auditProbabilityBps (evadeDen 50 - evadeNum 50 25) (evadeDen 50)
      (1200 + baseRewardPerCommitment + 1500) 1300 25 50 := by
  decide

/-- General form of the A2 break at the runtime constants: with declared cost
`C >= 75` (so `K = 12 C`) and any extra loss `slash`, full fabrication is
strictly profitable whenever the true cost exceeds
`P * (K + R + S) = 3 C + 25 + S / 4`. The margin over an honestly declared
cost is the factor `lambda = 3` plus the slash; nothing else. -/
theorem misdeclared_cost_break_threshold {declared trueCost slash k : Nat} (hk : 3 ≤ k)
    (hdecl : 75 ≤ declared) (hgap : 12 * declared + 100 + slash < 4 * trueCost) :
    ¬ Deterred auditProbabilityBps (evadeDen k - evadeNum k k) (evadeDen k)
      (collateral safetyMarginX100 auditProbabilityBps declared baseRewardPerCommitment
        + baseRewardPerCommitment + slash) trueCost k k := by
  rw [full_fabrication_deterred_iff hk, collateral_runtime]
  simp only [auditProbabilityBps, baseRewardPerCommitment]
  omega

/-- Runtime instance of `profitable_partial_imp_full`: its hypothesis is met
by `misdeclared_cost_break_partial`, so full fabrication is profitable there
too. -/
example : auditProbabilityBps * (1200 + baseRewardPerCommitment + 1500) < 10000 * 1300 :=
  profitable_partial_imp_full (k := 50) (j := 25) (by decide) misdeclared_cost_break_partial

/-- Runtime instance of `full_fabrication_deterred_iff`. -/
example : Deterred auditProbabilityBps (evadeDen 500 - evadeNum 500 500) (evadeDen 500)
      1300 100 500 500 ↔ 10000 * 100 ≤ auditProbabilityBps * 1300 :=
  full_fabrication_deterred_iff (by decide)

/-- Runtime instance of `misdeclared_cost_break_threshold`: declared `100`,
true `701`, slash `1500`. -/
example : ¬ Deterred auditProbabilityBps (evadeDen 50 - evadeNum 50 50) (evadeDen 50)
    (collateral safetyMarginX100 auditProbabilityBps 100 baseRewardPerCommitment
      + baseRewardPerCommitment + 1500) 701 50 50 :=
  misdeclared_cost_break_threshold (by decide) (by decide) (by decide)

/-- The slash figure used above is the first-offence audit-failure slash on
the minimum worker bond. -/
example : minWorkerBond * auditFailureSlashBps / bpsDenom = 1500 := by decide

/-- **Conditional break (§3, assumption A3).** A selected audit that ends
INCONCLUSIVE with a reveal digest present RELEASES the collateral
(`settle_commitment_collateral(key, reveal_missing)` with
`reveal_missing = false`, `chain/pallets/fl-pow/src/lib.rs:2794`) and only
withholds the contribution. IF a fabricating worker could make its selected
audits end that way, its loss when selected would be the reward alone, and at
the runtime constants full fabrication would be strictly profitable for any
true cost above `P * R = 25`, independent of `K`. Whether a worker can force
that outcome is NOT established here. -/
theorem inconclusive_releases_collateral_break :
    ¬ Deterred auditProbabilityBps (evadeDen 50 - evadeNum 50 50) (evadeDen 50)
      baseRewardPerCommitment 26 50 50 := by
  decide

/-- **Break (§3, assumption A1).** If the deviation is not detectable when
opened (detection numerator `0`, as §4 exhibits), no collateral, reward or
slash of any size deters any positive saving. -/
theorem undetectable_undeterred {pBps dDen loss cost j k : Nat}
    (hd : 0 < dDen) (hc : 0 < cost) (hj : 0 < j) :
    ¬ Deterred pBps 0 dDen loss cost j k := by
  unfold Deterred
  have : 0 < 10000 * dDen * (cost * j) :=
    Nat.mul_pos (Nat.mul_pos (by decide) hd) (Nat.mul_pos hc hj)
  simp only [Nat.mul_zero, Nat.zero_mul]
  omega

/-- Runtime instance of `undetectable_undeterred`: `P = 25%`, `k = 500`, a
loss of one million, and still a one-unit saving is not deterred. -/
example : ¬ Deterred auditProbabilityBps 0 (evadeDen 500) 1000000 1 1 500 :=
  undetectable_undeterred (by decide) (by decide) (by decide)

/-! ## §4 Within-epsilon drift

### What is modelled

The audit PREDICATE only. States are integer vectors (fixed-point
quantization units, one coordinate per index `d : ι`); the L-infinity
comparison "distance <= eps" is the coordinatewise two-sided bound `Within`.

* Per-step check (`fl/flchain_fl/transcript_audit.py:943-950`): re-execute one
  step FROM THE CLAIMED `state_before` and fail iff
  `parameter_deviation > epsilon`.
* Window check (`transcript_audit.py:960-986`, metric
  `continuous_rollout_deviation`, `:1831-1877`): start from the claimed
  `state_before` of the first window step, carry the RECOMPUTED state through
  three steps, take the maximum over the three prefixes
  (`max(previous_deviation, deviation)`, `:1871`) and fail iff
  `drift > epsilon`. "The same calibrated epsilon covers the whole window,
  not 3*epsilon" (`:962`).

### What is NOT modelled

Training dynamics. The step map `F` is an arbitrary parameter; the passing
theorem needs it non-expansive in L-infinity and the `k * delta` end-to-end
figure is for the purely additive map. Real optimizers can contract or
amplify. Also not modelled: optimizer-state coordinates (fold them into the
state vector with their `lr` weight, `transcript_audit.py:810-819`), the
minimum over tie-break candidates, floating-point effects, and every check
other than check 4 and the rollout window.
-/

section Drift

variable {ι : Type}

/-- L-infinity distance at most `eps`, coordinatewise. A finding is raised iff
this fails (`fl/flchain_fl/transcript_audit.py:943`, `:982`). -/
def Within (eps : Int) (u v : ι → Int) : Prop :=
  ∀ d, -eps ≤ u d - v d ∧ u d - v d ≤ eps

/-- Check 4 on one opened step `i`: the claimed successor `c (i+1)` is within
`eps` of the step re-executed from the claimed predecessor `c i`
(`fl/flchain_fl/transcript_audit.py:887-890`, `:943-950`). -/
def stepOK (eps : Int) (F : Nat → (ι → Int) → (ι → Int)) (c : Nat → ι → Int)
    (i : Nat) : Prop :=
  Within eps (c (i + 1)) (F i (c i))

/-- The three-step rollout check starting at step `s`: every prefix of the
continuous replay from the claimed `c s` is within the SAME `eps` of the
claimed states (`fl/flchain_fl/transcript_audit.py:1831-1877`, `:982`). -/
def windowOK (eps : Int) (F : Nat → (ι → Int) → (ι → Int)) (c : Nat → ι → Int)
    (s : Nat) : Prop :=
  Within eps (c (s + 1)) (F s (c s)) ∧
  Within eps (c (s + 2)) (F (s + 1) (F s (c s))) ∧
  Within eps (c (s + 3)) (F (s + 2) (F (s + 1) (F s (c s))))

/-- An audit with opened steps `sel` and rollout window at `s` returns no
tolerance finding. -/
def auditPass (eps : Int) (F : Nat → (ι → Int) → (ι → Int)) (c : Nat → ι → Int)
    (sel : List Nat) (s : Nat) : Prop :=
  (∀ i ∈ sel, stepOK eps F c i) ∧ windowOK eps F c s

/-- The honest step map never increases L-infinity distance. An assumption on
the dynamics, not a fact about training. -/
def NonExpansive (F : Nat → (ι → Int) → (ι → Int)) : Prop :=
  ∀ (i : Nat) (B : Int) (x y : ι → Int), Within B x y → Within B (F i x) (F i y)

/-- The honest trajectory from `theta0`. -/
def honest (F : Nat → (ι → Int) → (ι → Int)) (theta0 : ι → Int) : Nat → ι → Int
  | 0 => theta0
  | i + 1 => F i (honest F theta0 i)

/-- A claimed trajectory that adds a deviation `delta i` after every genuine
step from its own previous claimed state. -/
def drifted (F : Nat → (ι → Int) → (ι → Int)) (delta : Nat → ι → Int)
    (theta0 : ι → Int) : Nat → ι → Int
  | 0 => theta0
  | i + 1 => fun d => F i (drifted F delta theta0 i) d + delta i d

/-- The simple additive model: step `i` adds a state-independent increment
`g i`. -/
def additive (g : Nat → ι → Int) : Nat → (ι → Int) → (ι → Int) :=
  fun i x d => x d + g i d

theorem within_refl (x : ι → Int) : Within 0 x x := by
  intro d
  omega

theorem within_mono {B B' : Int} {u v : ι → Int} (h : B ≤ B') (hw : Within B u v) :
    Within B' u v := by
  intro d
  have := hw d
  omega

theorem additive_nonExpansive (g : Nat → ι → Int) : NonExpansive (additive g) := by
  intro i B x y h d
  have := h d
  simp only [additive]
  omega

/-- One drifted step widens the gap to a continuous replay by at most
`bound`. -/
theorem drifted_step {F : Nat → (ι → Int) → (ι → Int)} {delta : Nat → ι → Int}
    {theta0 : ι → Int} {bound : Int} (hF : NonExpansive F)
    (hdelta : ∀ i d, -bound ≤ delta i d ∧ delta i d ≤ bound)
    (i : Nat) (B : Int) (x : ι → Int) (h : Within B (drifted F delta theta0 i) x) :
    Within (B + bound) (drifted F delta theta0 (i + 1)) (F i x) := by
  intro d
  have h1 := hF i B _ _ h d
  have h2 := hdelta i d
  simp only [drifted]
  omega

/-- **Headline (§4, break).** If the honest dynamics are non-expansive and
every per-step deviation is bounded by `bound` with `3 * bound <= eps`, the
drifted trajectory passes EVERY audit: every choice of opened steps and every
window position. Detection probability is zero, with certainty, for every
beacon. -/
theorem drift_passes_every_audit {F : Nat → (ι → Int) → (ι → Int)}
    {delta : Nat → ι → Int} {theta0 : ι → Int} {bound eps : Int}
    (hF : NonExpansive F) (hdelta : ∀ i d, -bound ≤ delta i d ∧ delta i d ≤ bound)
    (hb : 0 ≤ bound) (heps : 3 * bound ≤ eps) (sel : List Nat) (s : Nat) :
    auditPass eps F (drifted F delta theta0) sel s := by
  unfold auditPass windowOK stepOK
  have one : ∀ i, Within (0 + bound) (drifted F delta theta0 (i + 1))
      (F i (drifted F delta theta0 i)) :=
    fun i => drifted_step hF hdelta i 0 _ (within_refl _)
  refine ⟨fun i _ => within_mono (by omega) (one i), ?_, ?_, ?_⟩
  · exact within_mono (by omega) (one s)
  · exact within_mono (by omega) (drifted_step hF hdelta (s + 1) _ _ (one s))
  · exact within_mono (by omega)
      (drifted_step hF hdelta (s + 2) _ _ (drifted_step hF hdelta (s + 1) _ _ (one s)))

/-- In the additive model a constant per-step deviation `delta0` accumulates
linearly: after `k` steps the claimed state is exactly `k * delta0` from the
honest one, in every coordinate. -/
theorem additive_drift_end_to_end (g : Nat → ι → Int) (delta0 : Int) (theta0 : ι → Int)
    (k : Nat) (d : ι) :
    drifted (additive g) (fun _ _ => delta0) theta0 k d
      - honest (additive g) theta0 k d = (k : Int) * delta0 := by
  induction k with
  | zero => simp [drifted, honest]
  | succ k ih =>
    simp only [drifted, honest, additive]
    rw [Int.natCast_succ, Int.add_mul]
    omega

/-- **Headline (§4, break, combined).** Additive model, constant per-step
deviation `delta0 >= 0` with `3 * delta0 <= eps`: the claimed trajectory
passes every possible audit AND ends `k * delta0` away from the honest
result. With `eps = 3 * delta0` that is `k * eps / 3`, unbounded in `k`. -/
theorem additive_drift_break (g : Nat → ι → Int) (delta0 eps : Int) (theta0 : ι → Int)
    (h0 : 0 ≤ delta0) (heps : 3 * delta0 ≤ eps) (k : Nat) :
    (∀ sel s, auditPass eps (additive g) (drifted (additive g) (fun _ _ => delta0) theta0)
      sel s) ∧
    (∀ d, drifted (additive g) (fun _ _ => delta0) theta0 k d
      - honest (additive g) theta0 k d = (k : Int) * delta0) :=
  ⟨fun sel s => drift_passes_every_audit (additive_nonExpansive g)
      (fun _ _ => by omega) h0 heps sel s,
   fun d => additive_drift_end_to_end g delta0 theta0 k d⟩

/-- The `3 * delta <= eps` threshold is tight in the additive model: a
constant deviation with `3 * delta0 > eps` fails the window check at EVERY
window position, so it is caught whenever the commitment is audited and the
replay is conclusive. The window therefore does bound per-step drift to
`eps / 3`, and nothing beyond that. -/
theorem additive_drift_caught (g : Nat → ι → Int) (delta0 eps : Int) (theta0 : ι → Int)
    (heps : eps < 3 * delta0) (d : ι) (s : Nat) :
    ¬ windowOK eps (additive g) (drifted (additive g) (fun _ _ => delta0) theta0) s := by
  intro h
  have h3 := h.2.2 d
  simp only [drifted, additive] at h3
  omega

/-- **Headline (§4, break, zero compute).** Additive model in which every
honest step moves every coordinate by at most `bound`, `3 * bound <= eps`.
The worker that performs NO training and claims the constant trajectory
`theta0, theta0, ...` passes every possible audit. This is full fabrication
with detection probability zero; by `undetectable_undeterred` no collateral
deters it. Whether real per-step movement is below `eps / 3` is an empirical
question about learning rate and tolerance that this file does not settle. -/
theorem skip_all_passes_every_audit (g : Nat → ι → Int) (bound eps : Int)
    (theta0 : ι → Int) (hg : ∀ i d, -bound ≤ g i d ∧ g i d ≤ bound)
    (heps : 3 * bound ≤ eps) (sel : List Nat) (s : Nat) :
    auditPass eps (additive g) (fun _ => theta0) sel s := by
  unfold auditPass windowOK stepOK
  refine ⟨fun i _ d => ?_, fun d => ?_, fun d => ?_, fun d => ?_⟩
  · have := hg i d
    simp only [additive]
    omega
  · have := hg s d
    simp only [additive]
    omega
  · have := hg s d
    have := hg (s + 1) d
    simp only [additive]
    omega
  · have := hg s d
    have := hg (s + 1) d
    have := hg (s + 2) d
    simp only [additive]
    omega

/-- Runtime instance of the drift break. Tolerance `eps = 8` quantization
units (the default), per-step deviation `2` units (`3 * 2 <= 8`), `k = 500`
steps: every audit passes and the final state is `1000` units = `125 * eps`
from the honest one. -/
example (g : Nat → ι → Int) (theta0 : ι → Int) :
    (∀ sel s, auditPass defaultEpsilonUnits (additive g)
      (drifted (additive g) (fun _ _ => 2) theta0) sel s) ∧
    (∀ d, drifted (additive g) (fun _ _ => 2) theta0 maxTrainSteps d
      - honest (additive g) theta0 maxTrainSteps d = 125 * defaultEpsilonUnits) := by
  have h := additive_drift_break g 2 defaultEpsilonUnits theta0 (by decide) (by decide)
    maxTrainSteps
  refine ⟨h.1, fun d => ?_⟩
  rw [h.2 d]
  decide

/-- Runtime instance of the zero-compute break: if every honest step moves
every coordinate by at most `2` units and `eps = 8`, claiming "nothing
changed" for all steps passes every audit. -/
example (g : Nat → ι → Int) (theta0 : ι → Int) (hg : ∀ i d, -2 ≤ g i d ∧ g i d ≤ 2)
    (sel : List Nat) (s : Nat) :
    auditPass defaultEpsilonUnits (additive g) (fun _ => theta0) sel s :=
  skip_all_passes_every_audit g 2 defaultEpsilonUnits theta0 hg (by decide) sel s

/-- Runtime instance of tightness: at `eps = 8` a constant deviation of `3`
units per step (`9 > 8`) fails every window. -/
example (g : Nat → ι → Int) (theta0 : ι → Int) (d : ι) (s : Nat) :
    ¬ windowOK defaultEpsilonUnits (additive g)
      (drifted (additive g) (fun _ _ => 3) theta0) s :=
  additive_drift_caught g 3 defaultEpsilonUnits theta0 (by decide) d s

end Drift

/-! ## §5 Correlation of the two extra openings

The two openings beyond the three anchors are not independent probes. By
`auditSelect_subset` any opened index that is not a raw draw lies in
`[start, start + 2]` with `start = min(p0, n - 3)`, a function of the first
anchor and `n` alone. The raw draws `p3, p4` are used only as filler when the
window overlaps `p1` or `p2`.

Consequences proved below.

* The window is blind to a fabricated PREFIX block `[0, j)` whenever the first
  anchor misses it. Against that placement the five openings detect exactly
  when a raw draw that was kept lands in the prefix.
* Exposure by position is not uniform: step `0` is opened by the window for
  one value of the first anchor, an interior step for three, step `n - 3` for
  five.

So a worker that fabricates some steps should fabricate the FIRST ones.
-/

/-- Any window position is opened. -/
theorem mem_of_in_window {n p0 p1 p2 p3 p4 x : Nat} (hn : 5 ≤ n)
    (hx : windowStart p0 n ≤ x ∧ x ≤ windowStart p0 n + 2) :
    x ∈ auditSelect n 5 [p0, p1, p2, p3, p4] := by
  have hw := window_selected (p1 := p1) (p2 := p2) (p3 := p3) (p4 := p4) (p0 := p0) hn
  unfold IsRolloutStart at hw
  have hcases : x = windowStart p0 n ∨ x = windowStart p0 n + 1 ∨ x = windowStart p0 n + 2 := by
    omega
  cases hcases with
  | inl h => exact h ▸ hw.1
  | inr h =>
    cases h with
    | inl h => exact h ▸ hw.2.1
    | inr h => exact h ▸ hw.2.2

/-- **Headline (§5).** An opened index that is not one of the five raw draws
is a window position, and the window is determined by the first anchor: the
extra openings carry no entropy beyond `p0`. -/
theorem extra_openings_determined_by_first_anchor {n p0 p1 p2 p3 p4 x : Nat} (hn : 5 ≤ n)
    (hx : x ∈ auditSelect n 5 [p0, p1, p2, p3, p4]) (hnot : x ∉ [p0, p1, p2, p3, p4]) :
    min p0 (n - 3) ≤ x ∧ x ≤ min p0 (n - 3) + 2 := by
  cases auditSelect_subset hn hx with
  | inl h => exact absurd h hnot
  | inr h => exact h

/-- When neither `p1` nor `p2` falls in the window of `p0` (the generic case),
no filler is used: the selection is exactly `{p1, p2}` plus the window. -/
theorem no_filler_selection {n p0 p1 p2 p3 p4 x : Nat} (h : Draws n p0 p1 p2 p3 p4)
    (h1 : ¬ (windowStart p0 n ≤ p1 ∧ p1 ≤ windowStart p0 n + 2))
    (h2 : ¬ (windowStart p0 n ≤ p2 ∧ p2 ≤ windowStart p0 n + 2))
    (hx : x ∈ auditSelect n 5 [p0, p1, p2, p3, p4]) :
    x = p1 ∨ x = p2 ∨ (windowStart p0 n ≤ x ∧ x ≤ windowStart p0 n + 2) := by
  have hn := h.five_le
  apply Classical.byContradiction
  intro hcon
  have ha := anchors_selected (p3 := p3) (p4 := p4) (p0 := p0) (p1 := p1) (p2 := p2) hn
  have hw := window_selected (p1 := p1) (p2 := p2) (p3 := p3) (p4 := p4) (p0 := p0) hn
  unfold IsRolloutStart at hw
  have hnd := h.nodup
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, or_false, not_or,
    List.nodup_nil, and_true, not_false_eq_true] at hnd
  have hsix : [x, p1, p2, windowStart p0 n, windowStart p0 n + 1,
      windowStart p0 n + 2].Nodup := by
    simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, or_false, not_or,
      List.nodup_nil, and_true, not_false_eq_true]
    omega
  have hsub : ∀ y ∈ [x, p1, p2, windowStart p0 n, windowStart p0 n + 1,
      windowStart p0 n + 2], y ∈ auditSelect n 5 [p0, p1, p2, p3, p4] := by
    intro y hy
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hy
    cases hy with
    | inl e => exact e ▸ hx
    | inr hy =>
      cases hy with
      | inl e => exact e ▸ ha.2.1
      | inr hy =>
        cases hy with
        | inl e => exact e ▸ ha.2.2
        | inr hy =>
          cases hy with
          | inl e => exact e ▸ hw.1
          | inr hy =>
            cases hy with
            | inl e => exact e ▸ hw.2.1
            | inr e => exact e ▸ hw.2.2
  have hlen := length_le_of_nodup_subset _ _ hsix hsub
  have h5 := auditSelect_length h
  simp only [List.length_cons, List.length_nil] at hlen
  omega

/-- The window never reaches into a prefix block that the first anchor
misses (`j + 3 <= n` keeps the clamp `n - 3` outside the block). -/
theorem window_blind_to_prefix {n p0 j : Nat} (hj : j + 3 ≤ n) (h0 : j ≤ p0) :
    j ≤ windowStart p0 n := by
  unfold windowStart
  omega

/-- **Headline (§5, break).** Fabricate the prefix block `[0, j)`. If the
three anchors miss it and neither `p1` nor `p2` falls in the window of `p0`,
then NO opened step is fabricated: the two extra openings contribute nothing,
and the audit is exactly the three-anchor spot check. -/
theorem prefix_blind_three_anchors {n p0 p1 p2 p3 p4 j : Nat} (h : Draws n p0 p1 p2 p3 p4)
    (hj : j + 3 ≤ n) (h0 : j ≤ p0) (hp1 : j ≤ p1) (hp2 : j ≤ p2)
    (h1 : ¬ (windowStart p0 n ≤ p1 ∧ p1 ≤ windowStart p0 n + 2))
    (h2 : ¬ (windowStart p0 n ≤ p2 ∧ p2 ≤ windowStart p0 n + 2)) :
    ∀ x ∈ auditSelect n 5 [p0, p1, p2, p3, p4], j ≤ x := by
  intro x hx
  have hw := window_blind_to_prefix hj h0
  cases no_filler_selection h h1 h2 hx with
  | inl e => omega
  | inr hrest =>
    cases hrest with
    | inl e => omega
    | inr hwin => omega

/-- **Headline (§5, break).** Fabricate the prefix block `[0, j)`. If all five
raw draws miss it, no opened step is fabricated. Hence the five correlated
openings evade at least as often as five uniform distinct probes would, and
by `prefix_blind_three_anchors` generically as often as three. -/
theorem prefix_blind_five_draws {n p0 p1 p2 p3 p4 j : Nat} (hn : 5 ≤ n) (hj : j + 3 ≤ n)
    (hall : ∀ y ∈ [p0, p1, p2, p3, p4], j ≤ y) :
    ∀ x ∈ auditSelect n 5 [p0, p1, p2, p3, p4], j ≤ x := by
  intro x hx
  have hw := window_blind_to_prefix hj (hall p0 (by simp))
  cases auditSelect_subset hn hx with
  | inl hmem => exact hall x hmem
  | inr hwin => omega

/-- Step `0` is opened only if a raw draw equals `0`: the window helps for
exactly one value of the first anchor (`p0 = 0`, which is itself a draw). -/
theorem step_zero_exposure {n p0 p1 p2 p3 p4 : Nat} (hn : 5 ≤ n)
    (h : 0 ∈ auditSelect n 5 [p0, p1, p2, p3, p4]) : 0 ∈ [p0, p1, p2, p3, p4] := by
  cases auditSelect_subset hn h with
  | inl hmem => exact hmem
  | inr hwin =>
    have : p0 = 0 := by
      unfold windowStart at hwin
      omega
    simp [this]

/-- An interior step `f` (`f + 3 <= n`) is opened for each of the three
first-anchor values `f - 2, f - 1, f`, whatever the other draws are. -/
theorem interior_step_exposure {n p0 p1 p2 p3 p4 f : Nat} (hn : 5 ≤ n) (hf : f + 3 ≤ n)
    (h : p0 ≤ f ∧ f ≤ p0 + 2) : f ∈ auditSelect n 5 [p0, p1, p2, p3, p4] := by
  apply mem_of_in_window hn
  unfold windowStart
  omega

/-- Step `n - 3` is opened for each of the FIVE first-anchor values
`n - 5 .. n - 1`, because the clamp at `lib.rs:244` maps `n - 2` and `n - 1`
onto the window `n - 3 .. n - 1`. -/
theorem tail_step_exposure {n p0 p1 p2 p3 p4 : Nat} (hn : 5 ≤ n) (h0 : n ≤ p0 + 5)
    (hlt : p0 < n) : n - 3 ∈ auditSelect n 5 [p0, p1, p2, p3, p4] := by
  apply mem_of_in_window hn
  unfold windowStart
  omega

/-- Number of first-anchor values `p0 < n` whose window contains step `f`. -/
def windowHits (n f : Nat) : Nat :=
  cnt (fun p0 => decide (windowStart p0 n ≤ f ∧ f ≤ windowStart p0 n + 2)) n

/-- Window exposure by position at `num_leaves = 50`: `1` for step 0, `2` for
step 1, `3` in the interior, `5, 4, 3` for the last three steps. -/
example : windowHits 50 0 = 1 ∧ windowHits 50 1 = 2 ∧ windowHits 50 25 = 3 ∧
    windowHits 50 47 = 5 ∧ windowHits 50 48 = 4 ∧ windowHits 50 49 = 3 := by decide

/-- Number of ordered 5-tuples of pairwise distinct draws below `n` whose
five-opening selection opens at least one step of `F`. Divided by
`n(n-1)(n-2)(n-3)(n-4)` this is the exact detection probability of the full
selection under uniform phase-1 draws. -/
def detect5 (n : Nat) (F : Nat → Bool) : Nat :=
  sumTo (fun p0 => sumTo (fun p1 => if p1 == p0 then 0 else
    sumTo (fun p2 => if p2 == p0 || p2 == p1 then 0 else
      sumTo (fun p3 => if p3 == p0 || p3 == p1 || p3 == p2 then 0 else
        sumTo (fun p4 => if p4 == p0 || p4 == p1 || p4 == p2 || p4 == p3 then 0 else
          if (auditSelect n 5 [p0, p1, p2, p3, p4]).any F then 1 else 0) n) n) n) n) n

set_option maxRecDepth 1000000 in
/-- **Break (§5, exhaustive).** Seven leaves, one fabricated step, all
`7 * 6 * 5 * 4 * 3 = 2520` draw vectors enumerated by the kernel. A fabricated
step `0` is opened by `1440` of them (`4/7`); a fabricated interior step `3`
by `1800` (`5/7`). Detection depends on WHERE the worker cheats, and the
first step is the cheapest place. -/
theorem position_dependent_detection_break :
    detect5 7 (fun i => i == 0) = 1440 ∧ detect5 7 (fun i => i == 3) = 1800 := by
  decide

/-- Runtime instance of `prefix_blind_three_anchors`: 50 leaves, steps `0..9`
fabricated (20% of the round), draws `[30, 12, 44, 3, 7]`. Two of the five raw
draws (`3` and `7`) hit fabricated steps, yet the audit opens none, because
the window displaced them. -/
example : ∀ x ∈ auditSelect 50 5 [30, 12, 44, 3, 7], 10 ≤ x :=
  prefix_blind_three_anchors (⟨by decide, by decide, by decide⟩ : Draws 50 30 12 44 3 7)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)

/-- Runtime instance of `prefix_blind_five_draws`. -/
example : ∀ x ∈ auditSelect 50 5 [30, 31, 44, 20, 17], 10 ≤ x :=
  prefix_blind_five_draws (by decide) (by decide) (by decide)

/-- Runtime instances of the exposure theorems at 50 leaves. -/
example : 0 ∈ [0, 12, 44, 3, 7] :=
  step_zero_exposure (n := 50) (by decide) (by decide)
example : 25 ∈ auditSelect 50 5 [23, 12, 44, 3, 7] :=
  interior_step_exposure (by decide) (by decide) (by decide)
example : 47 ∈ auditSelect 50 5 [49, 12, 44, 3, 7] :=
  tail_step_exposure (n := 50) (by decide) (by decide) (by decide)

/-- Runtime instance of `no_filler_selection`. -/
example : 8 = 49 ∨ 8 = 20 ∨ (windowStart 7 50 ≤ 8 ∧ 8 ≤ windowStart 7 50 + 2) :=
  no_filler_selection (⟨by decide, by decide, by decide⟩ : Draws 50 7 49 20 3 31)
    (by decide) (by decide) (by decide)

/-- Runtime instance of `extra_openings_determined_by_first_anchor`. -/
example : min 7 (50 - 3) ≤ 8 ∧ 8 ≤ min 7 (50 - 3) + 2 :=
  extra_openings_determined_by_first_anchor (n := 50) (p0 := 7) (p1 := 49) (p2 := 20)
    (p3 := 3) (p4 := 31) (x := 8) (by decide) (by decide) (by decide)

/-! ## Axiom audit -/

#print axioms selection_shape
#print axioms rollout_window_exists
#print axioms evadeTriples_eq
#print axioms allTriples_eq
#print axioms evade_antitone
#print axioms evade_strict_anti
#print axioms evade_eq_zero_iff
#print axioms detect_ge_linear
#print axioms detect_one_step
#print axioms evade_le_with_replacement
#print axioms collateral_spec
#print axioms collateral_runtime
#print axioms partial_cheating_deterred
#print axioms partial_cheating_margin
#print axioms profitable_partial_imp_full
#print axioms full_fabrication_deterred_iff
#print axioms misdeclared_cost_break_full
#print axioms misdeclared_cost_break_partial
#print axioms misdeclared_cost_break_threshold
#print axioms inconclusive_releases_collateral_break
#print axioms undetectable_undeterred
#print axioms drift_passes_every_audit
#print axioms additive_drift_break
#print axioms additive_drift_caught
#print axioms skip_all_passes_every_audit
#print axioms extra_openings_determined_by_first_anchor
#print axioms no_filler_selection
#print axioms prefix_blind_three_anchors
#print axioms prefix_blind_five_draws
#print axioms step_zero_exposure
#print axioms interior_step_exposure
#print axioms tail_step_exposure
#print axioms position_dependent_detection_break

end FlchainFormal.Detection
