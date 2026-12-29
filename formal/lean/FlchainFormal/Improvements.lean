import FlchainFormal.AuditScale
import FlchainFormal.MoE

/-!
# Improvements to the trillion-scale protocol (design study)

Nothing here changes the runtime, wire format or protocol; it proves properties of proposed
protocol changes, on top of `AuditScale.lean` (sampled audit) and `MoE.lean` (expert groups,
release at the deadline).  Core Lean 4 only: no Mathlib, no
`sorry`, no new axiom.

1. **Lazy trace commitment (按需提交审计轨迹)** §1–§3.
   Today (PR #219) a worker hashes every tensor of every step into a Merkle root while
   training (about 278 GB per step).  Proposal: per step the worker commits only its weight
   gradient `g_t` (0.8 GB); weights and optimizer state are *derived* from `θ_0` and the
   committed gradients by the fixed element-wise update rule; the full trace of a step is
   built and committed only after the step has been drawn for audit, and the audit sites are
   drawn from a second beacon after that root is on chain.
   * `vec_fold_coord`: with an element-wise update, coordinate `i` of the derived state after
     any number of steps depends only on coordinate `i` of the gradients, so a trajectory
     check opens one coordinate block of the gradient history, never a whole state.
   * `lazy_eq_eager`: a worker that builds the audited step's trace *after* seeing which step
     was drawn, as an arbitrary function `τ` of the step index, faces exactly the same site
     distribution as an eager worker who committed the traces `τ 0, …, τ (k-1)` up front.
     Choosing the trace after the step draw therefore gives no advantage.  This needs the
     sites to be drawn after the trace root is fixed (second beacon); without that the bound
     does not hold (sites known in advance can always be avoided).
   * `lazy_catch_rounds`: with `c` rounds of `M` sites (`t ≥ c·M`), the lazy audit catches
     with probability at least `(1 - 2^-c) · X`, `X` the step-averaged capped wrong mass of
     the traces the worker would produce.  There is no trajectory term to combine, because
     the trajectory is derived, so the constant is `1 - 2^-c` instead of `9/16`.
2. **Margin for a general detection constant** §4.  `margin_bridge_gen` and
   `lazy_audit_deters`: with detection at least `a/q · z` the unchanged on-chain collateral
   deters whenever the true cost is at most `a/q · λ` times the declared cost
   (`λ = 3`: 2.25× for `c = 2`, 2.625× for `c = 3`, versus 1.6875× today).
3. **Pay on release (释放照付)** §5.  A member who delivered its commitment is paid even
   if its group is released at the deadline, and its commitment stays auditable.  Then the
   release no longer enters any payoff (`por_release_irrelevant`), honest work pays exactly
   when `R > c` whatever the release probability (`por_honest_profitable_iff`), the reward
   floor drops from `10^4 C/(10^4 - ρ) + 1` to `C + 1` (`por_floor_le`), a staller can no
   longer push honest members' payoff below `R - c` (`por_griefing_impossible`, compare
   `MoE.break_forced_release_honest_loses`), and fabrication still loses under any joint law
   of audits and releases (`por_gap_single`).  This is a counterfactual definition, never a
   mint path. ADR 0090 caps compensation by actual collections. Training
   rewards still require the entire contribution loop and an open reward gate.
4. **Aggregate collateral for batched commitments** §6: one lock per batch covers any set
   of slashes inside it (`batch_lock_covers`).
5. **Paying the audit committee, with planted checks (抽查员报酬与钓鱼题)** §7.  Today
   committee work is unpaid.  With a fee `f` per checked site and a fraction `g` of planted
   sites whose answer the chain knows, a member who skips a site (saving `e`) is strictly
   worse off whenever `e < g · (f + S)` (`skip_site_loses`), for any set of skipped sites
   (`skip_any_loses`).
6. **Arithmetic of the headline numbers** §8, by `decide`.

Lazy equivalence requires the trace root to bind the committed training
result before an independent later beacon draws sites. Bound both waiting
windows. A missing root, missing beacon or unavailable opening cannot be
counted as a successful check. Handle attribution separately. The perfect
planted-check examples assume every planted miss is detected. For guesses
or identifiable checks use partial_detection below.
-/

namespace FlchainFormal.Improvements

open FlchainFormal.AuditScale
open FlchainFormal.Collateral (Sufficient)

/-! ## 1. Derived state: an element-wise update is coordinate-local -/

section Derived
variable {σ γ : Type}

/-- One optimizer step applied element-wise to a whole state vector. -/
def vecStep (u : σ → γ → σ) (θ : Nat → σ) (g : Nat → γ) : Nat → σ := fun i => u (θ i) (g i)

/-- **Coordinate locality.**  The state derived from `θ_0` and a list of gradients, read at
coordinate `i`, is the scalar fold over coordinate `i` of the gradients only.  So a verifier
who opens the `k` gradient values of one coordinate (one leaf of a coordinate-block tree)
recomputes that coordinate's whole weight and optimizer trajectory. -/
theorem vec_fold_coord (u : σ → γ → σ) (i : Nat) :
    ∀ (gs : List (Nat → γ)) (θ0 : Nat → σ),
      (gs.foldl (vecStep u) θ0) i = (gs.map (fun g => g i)).foldl u (θ0 i)
  | [], _ => rfl
  | g :: gs, θ0 => by
      simp only [List.foldl, List.map]
      exact vec_fold_coord u i gs (vecStep u θ0 g)

/-- Same for every prefix: the state after `j` steps at coordinate `i`. -/
theorem vec_prefix_coord (u : σ → γ → σ) (i j : Nat) (gs : List (Nat → γ)) (θ0 : Nat → σ) :
    ((gs.take j).foldl (vecStep u) θ0) i = ((gs.map (fun g => g i)).take j).foldl u (θ0 i) := by
  rw [vec_fold_coord, List.map_take]

/-- **Two workers who committed the same gradients have the same state everywhere**; with the
binding of `AuditScale.opening_is_committed`, a verified opening of a coordinate's gradients
therefore fixes that coordinate's trajectory. -/
theorem derived_agree (u : σ → γ → σ) (i : Nat) (θ0 : Nat → σ) {gs hs : List (Nat → γ)}
    (h : gs.map (fun g => g i) = hs.map (fun g => g i)) :
    (gs.foldl (vecStep u) θ0) i = (hs.foldl (vecStep u) θ0) i := by
  rw [vec_fold_coord, vec_fold_coord, h]

end Derived

/-! ## 2. Building the trace after the step is drawn gives no advantage -/

section Lazy
variable {α β : Type}

theorem unif_map (f : α → β) (xs : List α) :
    unif (xs.map f) = (unif xs).map (fun p => (p.1, f p.2)) := by
  unfold unif; rw [rlen_map, List.map_map, List.map_map]; rfl

theorem sbind_map {δ : Type} (d : Space α) (f : α → β) (g : β → Space δ) :
    sbind (d.map (fun p => (p.1, f p.2))) g = sbind d (fun a => g (f a)) := by
  unfold sbind
  induction d with
  | nil => rfl
  | cons p d ih => simp only [List.map_cons, List.flatMap_cons]; rw [ih]

/-- The lazy audit: a uniform step index `i < k`, then `t` sites in the trace `τ i` that the
worker builds only after learning `i`. -/
def lazyTraceSpace (τ : Nat → List (List Bool)) (k t : Nat) : Space (List Bool) :=
  sbind (unif (List.range k)) fun i => draws (siteSpace (τ i)) t

/-- **Adaptivity to the step draw is harmless.**  Whatever rule `τ` the worker uses to build
the drawn step's trace, the sites it faces are distributed exactly as in the eager audit of
the fixed list of traces `τ 0, …, τ (k-1)`.  (The sites themselves must be drawn after the
trace root is fixed; `τ` may depend on the step index, not on the sites.) -/
theorem lazy_eq_eager (τ : Nat → List (List Bool)) (k t : Nat) :
    lazyTraceSpace τ k t = traceSpace ((List.range k).map τ) t := by
  unfold lazyTraceSpace traceSpace
  rw [unif_map, sbind_map]

end Lazy

/-! ## 3. `c` rounds of sites: detection `1 - 2^-c` -/

/-- Per step: with `M` tensors and at least `c·M` sites, all sites miss with probability at
most `1 - (1 - 2^-c) · min(1, m)`, written without division. -/
theorem step_catch_rounds {ts : List (List Bool)} {M t : Nat} (c : Nat) (h0 : ts ≠ [])
    (h : ∀ T ∈ ts, T ≠ []) (hM : rlen ts = (M : Rat)) (ht : M * c ≤ t) :
    2 ^ c * (1 - 1 / rlen ts * wmass ts) ^ t ≤ 2 ^ c - (2 ^ c - 1) * capOne (wmass ts) := by
  have hr1 := one_le_rlen h0
  have hrp := rlen_pos h0
  have hγ0 : 0 ≤ 1 / rlen ts := by
    rw [Rat.div_def, Rat.one_mul]; exact Rat.le_of_lt (Rat.inv_pos.mpr hrp)
  have hγr : 1 / rlen ts * rlen ts = 1 := one_div_mul_self hrp
  have hγ1 : 1 / rlen ts ≤ 1 := by
    have := Rat.mul_le_mul_of_nonneg_left hr1 hγ0; grind
  have hMγ : (M : Rat) * (1 / rlen ts) = 1 := by rw [← hM, Rat.mul_comm]; exact hγr
  have hm0 := wmass_nonneg ts
  have hmle := wmass_le h
  have hmγ : wmass ts * (1 / rlen ts) ≤ 1 := by
    have := Rat.mul_le_mul_of_nonneg_right hmle hγ0; grind
  have hs := step_miss t hm0 hγ0 hγ1 hmγ
  have hb := miss_after_cM hγ0 hγ1 hMγ c
  obtain ⟨d, rfl⟩ : ∃ d, t = M * c + d := ⟨t - M * c, by omega⟩
  have ha := pow_anti (by grind : 0 ≤ 1 - 1 / rlen ts) (by grind) (M * c) d
  have h2c : (0 : Rat) ≤ 2 ^ c := pow_nonneg' (by grind) c
  have hqt : 2 ^ c * (1 - 1 / rlen ts) ^ (M * c + d) ≤ 1 := by
    have := Rat.mul_le_mul_of_nonneg_left ha h2c; grind
  have hc0 := capOne_nonneg hm0
  have hc1 := capOne_le_one (wmass ts)
  have hq0 : 0 ≤ (1 - 1 / rlen ts) ^ (M * c + d) := pow_nonneg' (by grind) _
  -- 2^c (1 - cap (1 - q)) = 2^c - cap (2^c - 2^c q) ≤ 2^c - cap (2^c - 1)
  have hs2 := Rat.mul_le_mul_of_nonneg_left hs h2c
  have hk : capOne (wmass ts) * (2 ^ c * (1 - 1 / rlen ts) ^ (M * c + d)) ≤ capOne (wmass ts) * 1 :=
    Rat.mul_le_mul_of_nonneg_left hqt hc0
  rw [Rat.mul_comm (1 / rlen ts)]
  grind

/-- Total weight of the trace space is one. -/
theorem trace_mass (steps : List (List (List Bool))) (t : Nat) (hs : steps ≠ [])
    (h0 : ∀ st ∈ steps, st ≠ []) (h : ∀ st ∈ steps, ∀ T ∈ st, T ≠ []) :
    prob (traceSpace steps t) (fun _ => true) = 1 := by
  have hd : ∀ (ts : List (List Bool)) (n : Nat), ts ≠ [] → (∀ T ∈ ts, T ≠ []) →
      prob (draws (siteSpace ts) n) (fun _ => true) = 1 := by
    intro ts n a b
    rw [prob_congr _ (F := fun l : List Bool => l.all fun _ => true) (by intro l; simp),
      prob_draws, site_mass a b]
    clear a b; induction n with
    | zero => rfl
    | succ n ih => rw [Rat.pow_succ, ih]; grind
  unfold traceSpace
  rw [prob_sbind, lsum_unif steps (fun st => prob (draws (siteSpace st) t) (fun _ => true))]
  have e : ∀ st ∈ steps, prob (draws (siteSpace st) t) (fun _ => true) = 1 :=
    fun st hst => hd st t (h0 st hst) (h st hst)
  rw [List.map_congr_left e, lsum_map_const, Rat.one_mul]
  exact one_div_mul_self (rlen_pos hs)

/-- **Trace audit with `c` rounds**: catch probability times `2^c` is at least
`(2^c - 1) · X`. -/
theorem trace_catch_rounds (steps : List (List (List Bool))) {M t : Nat} (c : Nat)
    (hs : steps ≠ []) (h0 : ∀ st ∈ steps, st ≠ []) (h : ∀ st ∈ steps, ∀ T ∈ st, T ≠ [])
    (hM : ∀ st ∈ steps, rlen st = (M : Rat)) (ht : M * c ≤ t) :
    (2 ^ c - 1) * Xof steps ≤
      2 ^ c * prob (traceSpace steps t) (fun l => !(l.all fun b => !b)) := by
  rw [prob_not, trace_mass steps t hs h0 h, trace_miss_eq steps t h0 h]
  have hK := rlen_pos hs
  have hw' : 0 ≤ 1 / rlen steps := by
    rw [Rat.div_def, Rat.one_mul]; exact Rat.le_of_lt (Rat.inv_pos.mpr hK)
  have h2c : (0 : Rat) ≤ 2 ^ c := pow_nonneg' (by grind) c
  have hstep : ∀ st ∈ steps, 2 ^ c * (1 - 1 / rlen st * wmass st) ^ t ≤
      2 ^ c + (-(2 ^ c - 1)) * capOne (wmass st) := by
    intro st hst
    have := step_catch_rounds c (h0 st hst) (h st hst) (hM st hst) ht
    grind
  have hsum := lsum_map_le steps hstep
  rw [lsum_map_add steps (fun _ => (2 ^ c : Rat)) (fun st => (-(2 ^ c - 1)) * capOne (wmass st)),
    lsum_map_const, lsum_map_mul, lsum_map_mul] at hsum
  have hT := Rat.mul_le_mul_of_nonneg_left hsum hw'
  have hKK := one_div_mul_self hK
  unfold Xof
  generalize lsum (steps.map fun st => (1 - 1 / rlen st * wmass st) ^ t) = A at *
  generalize lsum (steps.map fun st => capOne (wmass st)) = B at *
  generalize 1 / rlen steps = w at *
  generalize rlen steps = r at *
  generalize (2 : Rat) ^ c = Q at *
  have e1 : w * (Q * A) = Q * (w * A) := by grind
  have e2 : w * (Q * r + -(Q - 1) * B) = Q * (w * r) - (Q - 1) * (w * B) := by grind
  rw [e1, e2, hKK] at hT
  have e3 : Q * (1 - w * A) = Q - Q * (w * A) := by grind
  rw [e3]
  grind

/-- **The lazy audit with `c` rounds catches with probability at least `(1 - 2^-c)·X`**,
where `X` is the step-averaged capped wrong mass of the traces `τ i` the worker would build,
whatever rule `τ` it uses after seeing the drawn step. -/
theorem lazy_catch_rounds (τ : Nat → List (List Bool)) {k M t : Nat} (c : Nat) (hk : 0 < k)
    (h0 : ∀ i < k, τ i ≠ []) (h : ∀ i < k, ∀ T ∈ τ i, T ≠ [])
    (hM : ∀ i < k, rlen (τ i) = (M : Rat)) (ht : M * c ≤ t) :
    (2 ^ c - 1) * Xof ((List.range k).map τ) ≤
      2 ^ c * prob (lazyTraceSpace τ k t) (fun l => !(l.all fun b => !b)) := by
  rw [lazy_eq_eager]
  have hs : (List.range k).map τ ≠ [] := by
    cases k with
    | zero => omega
    | succ k => simp
  apply trace_catch_rounds _ c hs
  · intro st hst; obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hst
    exact h0 i (List.mem_range.mp hi)
  · intro st hst; obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hst
    exact h i (List.mem_range.mp hi)
  · intro st hst; obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hst
    exact hM i (List.mem_range.mp hi)
  · exact ht

/-! ## 4. Deterrence for a general detection constant `a/q` -/

/-- **Bridge to the unchanged on-chain collateral rule** for detection constant `a/q`: the
existing `Collateral.Sufficient` pays for the audit whenever the true cost `c` is at most
`a/q · λ` times the declared cost `C` (`λ = m/100`). -/
theorem margin_bridge_gen {P m R C K c a q : Nat} (hS : Sufficient P m R C K) (hP : 0 < P)
    (hR : 0 < R) (ha : 0 < a) (hc : 100 * q * c ≤ a * m * C) :
    10000 * q * c < a * P * (K + R) := by
  have h1 := Collateral.suff_cost hS
  -- h1 : m * (C * 10000) ≤ 100 * (P * K)
  have e1 : m * (C * 10000) = (m * C) * 10000 := (Nat.mul_assoc m C 10000).symm
  rw [e1] at h1
  have h2 : a * ((m * C) * 10000) ≤ a * (100 * (P * K)) := Nat.mul_le_mul_left a h1
  have h3 : 100 * (100 * q * c) ≤ 100 * (a * m * C) := Nat.mul_le_mul_left 100 hc
  have hPR : 0 < a * (P * R) := Nat.mul_pos ha (Nat.mul_pos hP hR)
  have e2 : a * ((m * C) * 10000) = 100 * (100 * (a * m * C)) := by
    rw [Nat.mul_assoc a m C]; generalize m * C = X; rw [Nat.mul_comm X 10000, ← Nat.mul_assoc,
      Nat.mul_comm a 10000, Nat.mul_assoc]; omega
  have e3 : a * (100 * (P * K)) = 100 * (a * (P * K)) := by
    rw [← Nat.mul_assoc, Nat.mul_comm a 100, Nat.mul_assoc]
  have e4 : 10000 * q * c = 100 * (100 * q * c) := by
    rw [show (10000 : Nat) = 100 * 100 from rfl, Nat.mul_assoc 100 100 q, Nat.mul_assoc 100 (100 * q) c]
  have e5 : a * P * (K + R) = a * (P * K) + a * (P * R) := by
    rw [Nat.mul_assoc, Nat.mul_add, Nat.mul_add]
  rw [e2, e3] at h2
  rw [e4, e5]
  generalize a * (P * K) = Y at *
  generalize a * (P * R) = Z at *
  generalize a * m * C = W at *
  generalize 100 * q * c = V at *
  omega

/-- **End to end with detection `a/q · z`** (`a = 2^c - 1`, `q = 2^c` for the lazy audit
with `c` rounds): deviating never pays, and strictly loses when it changes anything. -/
theorem lazy_audit_deters {P m R C K c a q : Nat} {saving D z : Rat}
    (hS : Sufficient P m R C K) (hP : 0 < P) (hR : 0 < R) (ha : 0 < a) (hq : 0 < q)
    (hc : 100 * q * c ≤ a * m * C) (hz : 0 ≤ z)
    (hsave : saving ≤ (c : Rat) * z) (hD : (a : Rat) / q * z ≤ D) :
    devPayoff R K c saving ((P : Rat) / 10000 * D) ≤ honPayoff R c ∧
      (0 < z → devPayoff R K c saving ((P : Rat) / 10000 * D) < honPayoff R c) := by
  have hb := margin_bridge_gen hS hP hR ha hc
  have hqr : ((10000 * q * c : Nat) : Rat) < ((a * P * (K + R) : Nat) : Rat) :=
    Rat.natCast_lt_natCast.mpr hb
  have hP0 : (0 : Rat) ≤ (P : Rat) / 10000 := by
    have := (Rat.natCast_le_natCast (a := 0) (b := P)).mpr (Nat.zero_le P); grind
  have hPD := Rat.mul_le_mul_of_nonneg_left hD hP0
  have hK : (0 : Rat) ≤ (K : Rat) := by
    have := (Rat.natCast_le_natCast (a := 0) (b := K)).mpr (Nat.zero_le K); grind
  have hR' : (0 : Rat) ≤ (R : Rat) := by
    have := (Rat.natCast_le_natCast (a := 0) (b := R)).mpr (Nat.zero_le R); grind
  have hq' : (0 : Rat) < (q : Rat) := by
    have := (Rat.natCast_lt_natCast (a := 0) (b := q)).mpr hq; grind
  have hmargin : (c : Rat) < (P : Rat) / 10000 * ((a : Rat) / q) * ((R : Rat) + K) := by
    have i1 : (10000 : Rat) * 10000⁻¹ = 1 := Rat.mul_inv_cancel 10000 (by decide)
    have i2 : (q : Rat) * (q : Rat)⁻¹ = 1 := Rat.mul_inv_cancel (q : Rat) (by grind)
    have hX : (P : Rat) / 10000 * ((a : Rat) / q) * ((R : Rat) + K) * (10000 * q)
        = (a : Rat) * P * (K + R) := by
      rw [Rat.div_def, Rat.div_def]
      generalize (10000 : Rat)⁻¹ = u at *
      generalize (q : Rat)⁻¹ = v at *
      grind
    push_cast at hqr
    by_cases hlt : (c : Rat) < (P : Rat) / 10000 * ((a : Rat) / q) * ((R : Rat) + K)
    · exact hlt
    · have hle : (P : Rat) / 10000 * ((a : Rat) / q) * ((R : Rat) + K) ≤ (c : Rat) := by grind
      have := Rat.mul_le_mul_of_nonneg_right hle (by grind : (0 : Rat) ≤ 10000 * q)
      grind
  have hab : 0 ≤ (a : Rat) / q := by
    have := (Rat.natCast_le_natCast (a := 0) (b := a)).mpr (Nat.zero_le a)
    rw [Rat.div_def]; exact Rat.mul_nonneg (by grind) (Rat.le_of_lt (Rat.inv_pos.mpr hq'))
  exact deviation_never_pays (P := (P : Rat) / 10000) (b := (a : Rat) / q) hz hsave
    (by rw [Rat.mul_assoc]; exact hPD) (by grind) hmargin

/-- The constants used in the report: with `λ = 3` (`m = 300`), a true cost up to
`9/4 C` (`c = 2`) or `21/8 C` (`c = 3`) satisfies the margin premise, against `27/16 C` for
the eager design (`AuditScale.margin_bridge`). -/
theorem margin_rounds_two (C : Nat) : 100 * 4 * ((9 * C) / 4) ≤ 3 * 300 * C := by omega
theorem margin_rounds_three (C : Nat) : 100 * 8 * ((21 * C) / 8) ≤ 7 * 300 * C := by omega

/-! ## 5. Pay on release (释放照付) -/

section PayOnRelease
open FlchainFormal.MoE FlchainFormal.Collateral

/-- Realised payoff when a delivered commitment is paid even if its group is released at the
deadline: the release flag is ignored; audits proceed as without release. -/
def realizedPOR (x : Commitment) (fab audited _released : Bool) : Int :=
  realizedRel x fab audited false

/-- The release flag no longer enters any payoff. -/
theorem por_release_irrelevant (x : Commitment) (f a r r' : Bool) :
    realizedPOR x f a r = realizedPOR x f a r' := rfl

/-- **No griefing.**  Whatever the release outcome, an honest member is paid `R - c`. -/
theorem por_griefing_impossible (x : Commitment) (a r : Bool) :
    realizedPOR x false a r = (x.R : Int) - x.c := by
  simp [realizedPOR, realizedRel]

/-- Compare `MoE.break_forced_release_honest_loses`: under the current rule a forced release
leaves an honest member at `-c`; under pay-on-release it is paid `R - c`, which is strictly
more whenever `R > 0`. -/
theorem por_beats_current_on_release (x : Commitment) (a : Bool) (hR : 0 < x.R) :
    realizedRel x false a true < realizedPOR x false a true := by
  simp [realizedPOR, realizedRel]; omega

/-- Pay-on-release is never worse for an honest member than the current rule. -/
theorem por_honest_dominates (x : Commitment) (a r : Bool) :
    realizedRel x false a r ≤ realizedPOR x false a r := by
  cases r <;> simp [realizedPOR, realizedRel] <;> omega

/-- **Participation without a release premise**: honest work pays exactly when `R > c`. -/
theorem por_honest_profitable_iff (x : Commitment) (a r : Bool) :
    0 < realizedPOR x false a r ↔ x.c < x.R := by
  rw [por_griefing_impossible]; omega

/-- **The reward floor drops** from `MoE.rewardFloor ρ C` to `C + 1`, for every `ρ`. -/
theorem por_floor_le (ρ C : Nat) (hρ : ρ < 10000) : C + 1 ≤ rewardFloor ρ C := by
  unfold rewardFloor
  have hd : 0 < 10000 - ρ := by omega
  have : C ≤ 10000 * C / (10000 - ρ) := by
    rw [Nat.le_div_iff_mul_le hd]
    calc C * (10000 - ρ) ≤ C * 10000 := Nat.mul_le_mul_left C (by omega)
      _ = 10000 * C := Nat.mul_comm _ _
  omega

/-- At `ρ = 20%` and `C = 10_000` the floor goes from `12_501` to `10_001`. -/
theorem por_floor_example : rewardFloor 2000 10000 = 12501 := by decide

theorem realizedPOR_gap (x : Commitment) (a r : Bool) :
    (if a then (x.K : Int) else 0) - (x.c : Int)
      ≤ realizedPOR x false a r - realizedPOR x true a r := realizedRel_gap x a false

/-- **Fabrication still loses**, for any joint law of audits and releases (any correlation,
even a worker who controls releases), given only the audit marginal `P`. -/
theorem por_gap_single (P : Nat) (Ω : List World2) (i : Nat)
    (hmarg : 10000 * auditWeight2 i Ω = P * totalWeight2 Ω) (x : Commitment) :
    (totalWeight2 Ω : Int) * ((P : Int) * x.K - 10000 * x.c)
      ≤ 10000 * (expect2 (fun a r => realizedPOR x false (a i) (r i)) Ω
          - expect2 (fun a r => realizedPOR x true (a i) (r i)) Ω) := by
  have hmono := expect2_mono (fun a _ => (if a i then (x.K : Int) else 0) - (x.c : Int))
    (fun a r => realizedPOR x false (a i) (r i)
      + -realizedPOR x true (a i) (r i))
    (fun a r => by have := realizedPOR_gap x (a i) (r i); omega) Ω
  rw [expect2_lower, expect2_add] at hmono
  have hneg : expect2 (fun a r => -realizedPOR x true (a i) (r i)) Ω
      = -expect2 (fun a r => realizedPOR x true (a i) (r i)) Ω := by
    clear hmono hmarg
    induction Ω with
    | nil => rfl
    | cons hd tl ih =>
      obtain ⟨w, a, r⟩ := hd
      simp only [expect2, ih, Int.mul_neg]
      omega
  rw [hneg] at hmono
  have hmI : 10000 * (auditWeight2 i Ω : Int) = (P : Int) * (totalWeight2 Ω : Int) := by
    have := congrArg (fun n : Nat => (n : Int)) hmarg
    simpa [Int.natCast_mul] using this
  have e : (totalWeight2 Ω : Int) * ((P : Int) * x.K - 10000 * x.c)
      = 10000 * ((auditWeight2 i Ω : Int) * x.K - (totalWeight2 Ω : Int) * x.c) := by
    have h1 : 10000 * ((auditWeight2 i Ω : Int) * x.K) = (totalWeight2 Ω : Int) * ((P : Int) * x.K) := by
      rw [← Int.mul_assoc, hmI, Int.mul_comm (P : Int), Int.mul_assoc]
    rw [Int.mul_sub, Int.mul_sub, h1]
    ac_rfl
  rw [e]
  exact Int.mul_le_mul_of_nonneg_left hmono (by decide)

end PayOnRelease

/-! ## 6. Batched commitments: one aggregate lock covers any slash set -/

/-- Sum of the entries of `ks` selected by `sel`. -/
def selSum : List Nat → List Bool → Nat
  | [], _ => 0
  | _ :: ks, [] => 0 + selSum ks []
  | k :: ks, b :: bs => (if b then k else 0) + selSum ks bs

/-- **One aggregate lock suffices.**  Locking `Σ K_i` once per batch covers the slashes of
any subset of the batch's commitments. -/
theorem batch_lock_covers : ∀ (ks : List Nat) (sel : List Bool), selSum ks sel ≤ ks.sum
  | [], _ => by simp [selSum]
  | k :: ks, [] => by have := batch_lock_covers ks []; simp [selSum]; omega
  | k :: ks, b :: bs => by
      have := batch_lock_covers ks bs
      simp only [selSum, List.sum_cons]; split <;> omega

/-! ## 7. Paying the committee, with planted checks -/

/-- Expected payoff of a committee member on one site: it is paid `f`; with probability
`g` (bps) the site is a planted check whose answer the chain knows; a member that skipped
the site (saving its cost `e`) and answered by guess is caught on a planted site, loses
the fee and is slashed `S`.  A diligent member always answers planted sites correctly. -/
def diligentSite (f e : Nat) : Int := 10000 * (f : Int) - 10000 * e
def skipSite (f g S : Nat) : Int := ((10000 - g : Nat) : Int) * f - (g : Int) * S

/-- **Skipping a site strictly loses** whenever `10^4 e < g·(f + S)`. -/
theorem skip_site_loses (f e g S : Nat) (hg : g ≤ 10000) (h : 10000 * e < g * (f + S)) :
    skipSite f g S < diligentSite f e := by
  unfold skipSite diligentSite
  have e1 : (((10000 - g : Nat) : Int)) = 10000 - (g : Int) := by omega
  rw [e1, Int.sub_mul]
  have h' : ((10000 * e : Nat) : Int) < ((g * (f + S) : Nat) : Int) := Int.ofNat_lt.mpr h
  rw [Int.natCast_mul, Int.natCast_mul, Int.natCast_add, Int.mul_add] at h'
  generalize (g : Int) * f = A at *
  generalize (g : Int) * S = B at *
  omega

/-- **Any set of skipped sites loses** (linearity): a member who skips the sites marked
`true` is strictly worse off than a diligent one as soon as it skips at least one. -/
theorem skip_any_loses (f e g S : Nat) (hg : g ≤ 10000) (h : 10000 * e < g * (f + S)) :
    ∀ skips : List Bool, skips.any id →
      (skips.map fun b => if b then skipSite f g S else diligentSite f e).sum
        < (skips.map fun _ => diligentSite f e).sum
  | [], hx => by simp at hx
  | b :: bs, hx => by
      have hs := skip_site_loses f e g S hg h
      by_cases hb : b
      · subst hb
        have hle : (bs.map fun b => if b then skipSite f g S else diligentSite f e).sum
            ≤ (bs.map fun _ => diligentSite f e).sum := by
          clear hx
          induction bs with
          | nil => simp
          | cons c cs ih => cases c <;> simp [List.sum_cons] at * <;> omega
        simp [List.sum_cons]; omega
      · simp [hb] at hx
        have := skip_any_loses f e g S hg h bs (by simpa using hx)
        simp [hb, List.sum_cons]; omega

/-- Example (report): with `g = 2%` planted sites, a fee of `1` and a slash of `100` per
planted miss, skipping pays only if a site costs more than `2.02` fee units. -/
theorem skip_example : 10000 * 2 < 200 * (1 + 100) := by decide

/-! ## 8. Arithmetic of the headline numbers -/

/-- Bytes hashed per training step: eager trace commitment (PR #219, `withStats` layout)
versus one fp32 weight gradient of a `201 277 440`-parameter group: more than 344× less. -/
theorem lazy_hash_ratio : 344 * (201277440 * 4) < 277511733248 := by decide

/-- Including the audited step's trace (25% audit rate, one step in `k = 500`, 275.1 GB built
at audit time): amortised hashing is still more than 294× less than eager. -/
theorem lazy_hash_amortised :
    294 * (201277440 * 4 * 2000 + 275096403968) < 277511733248 * 2000 := by decide

/-- A step at 2.4e14 FLOP on an H100 at 40% MFU takes about 0.6 s; reading 277.5 GB at
3.35 TB/s takes more than 82 ms, that is at least 13% of the step even before any hashing
work, while one gradient (0.8 GB) is under 0.25 ms of bandwidth. -/
theorem eager_bandwidth_floor : 277511733248 * 1000 > 82 * 3350000000000 := by decide

/-- For a row [x,y], the first component of (X Xᵀ) X depends on y.
    A Muon witness needs coupled blocks or authenticated intermediates.
    Even for AdamW, bind shared inputs such as global clipping first. -/
def coupledComponent (x y : Int) : Int := (x * x + y * y) * x

theorem coupled_counterexample :
    coupledComponent 1 0 ≠ coupledComponent 1 1 := by decide

/-- Use a lower bound on detection given a skip, in basis points.
    Includes both indistinguishability of plants and chance of a lucky guess. -/
def effectiveDetection (plantWhenSkipped missGivenPlant : Nat) : Nat :=
  plantWhenSkipped * missGivenPlant / 10000

theorem partial_detection (f e p m S : Nat)
    (hb : effectiveDetection p m ≤ 10000)
    (h : 10000 * e < effectiveDetection p m * (f + S)) :
    skipSite f (effectiveDetection p m) S < diligentSite f e :=
  skip_site_loses f e (effectiveDetection p m) S hb h

theorem recognizable_plants :
    skipSite 1 (effectiveDetection 0 10000) 100 > diligentSite 1 1 := by decide

#print axioms coupled_counterexample
#print axioms partial_detection
#print axioms recognizable_plants

end FlchainFormal.Improvements

/-! ## Axiom audit -/
section Axioms
open FlchainFormal.Improvements
#print axioms vec_fold_coord
#print axioms derived_agree
#print axioms lazy_eq_eager
#print axioms step_catch_rounds
#print axioms trace_catch_rounds
#print axioms lazy_catch_rounds
#print axioms margin_bridge_gen
#print axioms lazy_audit_deters
#print axioms por_release_irrelevant
#print axioms por_griefing_impossible
#print axioms por_beats_current_on_release
#print axioms por_honest_profitable_iff
#print axioms por_floor_le
#print axioms por_floor_example
#print axioms por_gap_single
#print axioms batch_lock_covers
#print axioms skip_site_loses
#print axioms skip_any_loses
#print axioms lazy_hash_ratio
#print axioms lazy_hash_amortised
#print axioms vec_prefix_coord
#print axioms unif_map
#print axioms sbind_map
#print axioms trace_mass
#print axioms margin_rounds_two
#print axioms margin_rounds_three
#print axioms por_honest_dominates
#print axioms realizedPOR_gap
#print axioms skip_example
#print axioms eager_bandwidth_floor
end Axioms
