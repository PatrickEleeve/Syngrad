import FlchainFormal.AuditScale

/-!
# Succinct proofs for the sampled audit: what can be proved

Companion to the report "为抽查审计设计零知识证明方案".  The audit of `AuditScale.lean` opens
single elements of a drawn step and recomputes them with a floating-point tolerance.  The
proposed replacement proves, for a drawn step and a few drawn micro-batches, that *every*
matrix-multiplication output satisfies the same tolerance relation, with a sumcheck argument
over a prime field, plus range and table lookups.  This file proves the parts of that argument
that are mathematics rather than cryptography:

1. No wraparound (`eq_of_dvd_small`, `dot_lift`, `crt_lift`): an integer identity checked
   modulo a large enough prime (or a product of primes) holds over the integers.
2. Dyadic scaling (`scaled_dot`, `dyadic_lift`): with one power-of-two exponent per row of
   the left operand and per column of the right operand, a dot product of floating-point
   values is an integer dot product, so the field check is the rational check.
3. The error envelope (`tol_linear`, `envelope_of_slacks`, `honest_slacks`, `envelope_passes`):
   two non-negative range-checked slacks per output imply exactly the acceptance predicate the
   sampled audit already uses, and an honest worker can always produce them.
4. Lookups for non-linear functions with rounded inputs (`lipschitz_lookup_passes`).
5. Round-by-round soundness (`fail_bound`, `sumcheck_error`): if in each round a cheating
   prover survives on at most `d` of the `|F|` challenges, whatever happened before, a false
   claim survives `n` rounds with probability at most `n·d/|F|`.  The root bound itself (a
   non-zero univariate polynomial of degree `d` has at most `d` roots) is a premise here.
6. Detection and deterrence (`microbatch_catch`, `stages_lower`, `sparse_gap`,
   `zk_audit_deters`): a deviation inside a drawn micro-batch is caught unless the
   cryptography fails; one wrong value per step, which today's element sampling almost never
   sees, is caught with probability at least `(1-ε)/16` per audit.
7. A failed Boolean list contains a false entry. A hypothetical direct
   fraud-proof design would also need an authenticated check index, openings
   against the committed transcript, data availability during a bounded
   challenge window and a metered chain verifier. Missing evidence leaves
   the outcome inconclusive. The current challenge uses a second committee.
   There is no zero-knowledge masking proof, prover memory bound or hardware
   measurement here. Treat privacy and single-challenger recovery as goals.

Assumed, not proved: the polynomial commitment is binding (stated as an injective opening,
as `AuditScale` does for Merkle trees), Fiat–Shamir with an unpredictable beacon, the root
bound of univariate polynomials over a field, and that honest values fit the stated integer
ranges (checked by the worker before it proves).
-/

namespace FlchainFormal.ZkAudit
open FlchainFormal.AuditScale

/-! ## 1. No wraparound -/

/-- If `M` divides `x - y` and `|x - y| < M`, then `x = y`. -/
theorem eq_of_dvd_small {M x y : Int} (hd : M ∣ x - y) (hlt : (x - y).natAbs < M.natAbs) :
    x = y := by
  have h0 : x - y = 0 := by
    rcases hd with ⟨c, hc⟩
    rcases Nat.eq_zero_or_pos c.natAbs with h | h
    · have : c = 0 := Int.natAbs_eq_zero.mp (by omega)
      rw [hc, this, Int.mul_zero]
    · have : (x - y).natAbs = M.natAbs * c.natAbs := by rw [hc, Int.natAbs_mul]
      have : M.natAbs ≤ M.natAbs * c.natAbs := Nat.le_mul_of_pos_right _ (by omega)
      omega
  omega

/-- Integer dot product. -/
def idot : List (Int × Int) → Int
  | [] => 0
  | p :: L => p.1 * p.2 + idot L

theorem natAbs_idot_le (A B : Nat) : ∀ L : List (Int × Int),
    (∀ p ∈ L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B) → (idot L).natAbs ≤ L.length * (A * B)
  | [], _ => by simp [idot]
  | p :: L, h => by
      have hp := h p (by simp)
      have ih := natAbs_idot_le A B L (fun q hq => h q (by simp [hq]))
      simp only [idot, List.length_cons]
      have h1 : (p.1 * p.2).natAbs ≤ A * B := by
        rw [Int.natAbs_mul]; exact Nat.mul_le_mul hp.1 hp.2
      have h2 := Int.natAbs_add_le (p.1 * p.2) (idot L)
      rw [Nat.succ_mul]
      omega

/-- **Dot products do not wrap.**  `k` terms with `|a| ≤ A`, `|b| ≤ B`, a claimed value
`|c| ≤ C`, and a modulus above `k·A·B + C`: a check modulo `M` is a check over the integers. -/
theorem dot_lift {M : Int} {A B C : Nat} (L : List (Int × Int)) (c : Int)
    (hab : ∀ p ∈ L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B) (hc : c.natAbs ≤ C)
    (hM : L.length * (A * B) + C < M.natAbs) (hd : M ∣ idot L - c) : idot L = c := by
  apply eq_of_dvd_small hd
  have h1 := natAbs_idot_le A B L hab
  have h2 : (idot L - c).natAbs ≤ (idot L).natAbs + c.natAbs := by
    have := Int.natAbs_add_le (idot L) (-c)
    rw [Int.natAbs_neg] at this
    simpa [Int.sub_eq_add_neg] using this
  omega

/-- **Several primes.**  If `p` and `q` each divide `z`, with `gcd(p, q) = 1`, then `p·q`
divides `z`; with `|z| < p·q` the identity holds over the integers.  (Checking modulo several
31-bit primes is the alternative to one 127-bit prime.) -/
theorem crt_lift {p q : Nat} {z : Int} (hcop : Nat.gcd p q = 1)
    (hp : (p : Int) ∣ z) (hq : (q : Int) ∣ z) (hlt : z.natAbs < p * q) : z = 0 := by
  have hp' : p ∣ z.natAbs := Int.ofNat_dvd_left.mp hp
  have hq' : q ∣ z.natAbs := Int.ofNat_dvd_left.mp hq
  have hpq : p * q ∣ z.natAbs := Nat.Coprime.mul_dvd_of_dvd_of_dvd hcop hp' hq'
  rcases hpq with ⟨c, hc⟩
  rcases Nat.eq_zero_or_pos c with h | h
  · rw [h, Nat.mul_zero] at hc; omega
  · have : p * q ≤ p * q * c := Nat.le_mul_of_pos_right _ h
    omega

/-- The reference sizes: values below `2^47` after scaling, `k ≤ 2^16` terms, claims below
`2^111`; one Mersenne prime `2^127 - 1` leaves room. -/
theorem reference_no_wrap :
    2 ^ 16 * (2 ^ 47 * 2 ^ 47) + 2 ^ 111 < 2 ^ 127 - 1 := by decide

/-! ## 2. Dyadic scaling: floating-point dot products are integer dot products -/

/-- Rational dot product. -/
def rdot : List (Rat × Rat) → Rat
  | [] => 0
  | p :: L => p.1 * p.2 + rdot L

theorem rdot_scale (s : Rat) : ∀ L : List (Int × Int),
    rdot (L.map fun p => ((p.1 : Rat) * s, (p.2 : Rat))) = s * ((idot L : Int) : Rat)
  | [] => by simp [rdot, idot]
  | p :: L => by
      simp only [List.map, rdot, idot]
      rw [rdot_scale s L]
      push_cast
      grind

theorem rdot_scale_right (t : Rat) : ∀ L : List (Rat × Int),
    rdot (L.map fun p => (p.1, (p.2 : Rat) * t)) = t * rdot (L.map fun p => (p.1, (p.2 : Rat)))
  | [] => by simp [rdot]
  | p :: L => by
      simp only [List.map, rdot]
      rw [rdot_scale_right t L]
      grind

/-- **Scaled dot product.**  Row `i` of the left operand is `a_z · 2^{-s}` and column `j` of
the right operand is `b_z · 2^{-t}` with integer `a_z, b_z`: the exact rational dot product is
the integer dot product times `2^{-(s+t)}`.  (One exponent per row and per column, as in
block-scaled formats; it is shared by every term of the dot product.) -/
theorem scaled_dot (s t : Nat) (L : List (Int × Int)) :
    rdot (L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), (p.2 : Rat) * (1 / 2 ^ t)))
      = ((idot L : Int) : Rat) / 2 ^ (s + t) := by
  have e : (L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), (p.2 : Rat) * (1 / 2 ^ t)))
      = ((L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), p.2)).map
          fun q : Rat × Int => (q.1, (q.2 : Rat) * (1 / 2 ^ t))) := by
    simp [List.map_map, Function.comp_def]
  rw [e, rdot_scale_right]
  have e2 : ((L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), p.2)).map
      fun q : Rat × Int => (q.1, (q.2 : Rat)))
      = L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), (p.2 : Rat)) := by
    simp [List.map_map, Function.comp_def]
  rw [e2, rdot_scale]
  have hpow : (2 : Rat) ^ (s + t) = 2 ^ s * 2 ^ t := pow_add' 2 s t
  have hs : (0 : Rat) < 2 ^ s := Rat.pow_pos (by decide)
  have ht : (0 : Rat) < 2 ^ t := Rat.pow_pos (by decide)
  rw [hpow]
  have hs0 : (2 : Rat) ^ s ≠ 0 := by grind
  have ht0 : (2 : Rat) ^ t ≠ 0 := by grind
  grind

/-- **The field check is the rational check.**  If the scaled integers satisfy the identity
modulo `M` without wraparound, the exact rational dot product equals the committed claim
`c · 2^{-(s+t)}`. -/
theorem dyadic_lift {M : Int} {A B C : Nat} (s t : Nat) (L : List (Int × Int)) (c : Int)
    (hab : ∀ p ∈ L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B) (hc : c.natAbs ≤ C)
    (hM : L.length * (A * B) + C < M.natAbs) (hd : M ∣ idot L - c) :
    rdot (L.map fun p => ((p.1 : Rat) * (1 / 2 ^ s), (p.2 : Rat) * (1 / 2 ^ t)))
      = (c : Rat) / 2 ^ (s + t) := by
  rw [scaled_dot, dot_lift L c hab hc hM hd]


/-! ## 3. The error envelope: every output, the same acceptance predicate

The sampled audit accepts an opened output `o` against the exact value `ex` when
`|o - ex| ≤ tol u uo n S` with `S = Σ |a_z|·|b_z|`.  The tolerance is linear in `S`.  The
proof commits `T = |A|·|B|` (a second matrix product, checked by its own sumcheck) and the
error `E = O - A·B`, and range-checks the two slacks `g·T + η - E` and `g·T + η + E`. -/

/-- The tolerance is a constant times the absolute sum. -/
theorem tol_linear (u uo : Rat) (n : Nat) (S : Rat) :
    tol u uo n S = ((1 + u) ^ n * (1 + uo) - 1) * S := by
  unfold tol; grind

/-- Two non-negative slacks are exactly the two-sided bound. -/
theorem envelope_of_slacks {o ex g T η : Rat} (h1 : 0 ≤ g * T + η - (o - ex))
    (h2 : 0 ≤ g * T + η + (o - ex)) : rabs (o - ex) ≤ g * T + η :=
  rabs_le (by grind) (by grind)

/-- Conversely, a value inside the bound has both slacks in `[0, 2(gT+η)]`, so a range check
of width `R` bits suffices whenever `2(gT+η) < 2^R`. -/
theorem honest_slacks {o ex g T η : Rat} (h : rabs (o - ex) ≤ g * T + η) :
    0 ≤ g * T + η - (o - ex) ∧ g * T + η - (o - ex) ≤ 2 * (g * T + η) ∧
      0 ≤ g * T + η + (o - ex) ∧ g * T + η + (o - ex) ≤ 2 * (g * T + η) := by
  have := le_rabs (o - ex); have := neg_le_rabs (o - ex)
  refine ⟨by grind, by grind, by grind, by grind⟩

/-- **Completeness.**  An honest output — any summation order, stored with rounding `δo` —
has non-negative slacks for any public constant `ĝ ≥ (1+u)^n (1+u_o) - 1` (the verifier
rounds the constant up to a power-of-two fraction) and any `η ≥ 0`. -/
theorem envelope_passes {u uo δo ĝ η : Rat} (hu : 0 ≤ u) (huo : rabs δo ≤ uo) {e : SumTree}
    {v : Rat} (h : Rounded u e v) (hg : (1 + u) ^ e.terms.length * (1 + uo) - 1 ≤ ĝ)
    (hη : 0 ≤ η) :
    0 ≤ ĝ * e.absSum + η - (v * (1 + δo) - e.exact) ∧
      0 ≤ ĝ * e.absSum + η + (v * (1 + δo) - e.exact) := by
  have h1 := honest_passes hu huo h
  rw [tol_linear] at h1
  have h2 := mul_le_mul_r hg (SumTree.absSum_nonneg e)
  have := le_rabs (v * (1 + δo) - e.exact); have := neg_le_rabs (v * (1 + δo) - e.exact)
  exact ⟨by grind, by grind⟩

/-- **Same predicate.**  With `ĝ` equal to the tolerance constant and `η = 0`, the slack check
accepts exactly the values the sampled audit accepts at a site. -/
theorem envelope_iff_audit {o ex u uo : Rat} {n : Nat} {S : Rat} :
    (0 ≤ ((1 + u) ^ n * (1 + uo) - 1) * S + 0 - (o - ex) ∧
      0 ≤ ((1 + u) ^ n * (1 + uo) - 1) * S + 0 + (o - ex)) ↔ rabs (o - ex) ≤ tol u uo n S := by
  rw [tol_linear]
  constructor
  · intro h; have := envelope_of_slacks h.1 h.2; grind
  · intro h
    have h' : rabs (o - ex) ≤ ((1 + u) ^ n * (1 + uo) - 1) * S + 0 := by grind
    have := honest_slacks h'
    exact ⟨this.1, this.2.2.1⟩

/-- Rounding the public constant up only widens the accepted set, by `(ĝ - g)·T`. -/
theorem envelope_mono {o ex g ĝ T η : Rat} (hT : 0 ≤ T) (hg : g ≤ ĝ)
    (h : rabs (o - ex) ≤ g * T + η) : rabs (o - ex) ≤ ĝ * T + η := by
  have := mul_le_mul_r hg hT; grind

/-- Absolute values of a pair list. -/
def absPairs (L : List (Int × Int)) : List (Int × Int) := L.map fun p => (p.1.natAbs, p.2.natAbs)

theorem absPairs_bound {A B : Nat} (L : List (Int × Int))
    (h : ∀ p ∈ L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B) :
    ∀ p ∈ absPairs L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B := by
  intro p hp
  simp only [absPairs, List.mem_map] at hp
  rcases hp with ⟨q, hq, rfl⟩
  simpa using h q hq

theorem absPairs_length (L : List (Int × Int)) : (absPairs L).length = L.length := by
  simp [absPairs]

/-- **One output entry, end to end, in integers.**  The worker commits, in the scaled integer
grid of the entry, the row `a`, the column `b`, the output `o`, the error `e`, the absolute
product `t`, and the two slacks.  The field checks are: `a·b = o - e` and `|a|·|b| = t`
(each by a sumcheck, here as divisibility by `M`), the two slack identities, and the range
checks `0 ≤ s₁, s₂`.  If nothing wraps, the entry satisfies the envelope over the integers:
`|o - a·b| ≤ G·t + η` with `t = Σ |a_z|·|b_z|`. -/
theorem entry_sound {M : Int} {A B C : Nat} (L : List (Int × Int)) (o e t G η s₁ s₂ : Int)
    (hab : ∀ p ∈ L, p.1.natAbs ≤ A ∧ p.2.natAbs ≤ B)
    (hoe : (o - e).natAbs ≤ C) (ht : t.natAbs ≤ C)
    (hM : L.length * (A * B) + C < M.natAbs)
    (h1 : M ∣ idot L - (o - e)) (h2 : M ∣ idot (absPairs L) - t)
    (hs₁ : s₁ = G * t + η - e) (hs₂ : s₂ = G * t + η + e) (r₁ : 0 ≤ s₁) (r₂ : 0 ≤ s₂) :
    t = idot (absPairs L) ∧ o - idot L ≤ G * t + η ∧ -(G * t + η) ≤ o - idot L := by
  have d1 := dot_lift L (o - e) hab hoe hM h1
  have d2 := dot_lift (absPairs L) t (absPairs_bound L hab) ht
    (by rw [absPairs_length]; exact hM) h2
  refine ⟨d2.symm, by omega, by omega⟩

/-! ## 4. Non-linear functions: table lookups on rounded inputs

A BF16 input has 65,536 values, so a unary function of a BF16 input is a table.  An FP32 input
(a softmax exponent, say) is first rounded to a public grid `x'` with `|x - x'| ≤ δ` (a range
check), and the table at `x'` stores the centre `f(x')` and a radius.  With a Lipschitz bound
`|f(x) - f(x')| ≤ Lip·δ` the radius below accepts every honest output. -/

theorem lipschitz_lookup_passes {fx fx' y ν Lip δ : Rat} (hν : 0 ≤ ν)
    (hf : rabs (fx - fx') ≤ Lip * δ) (hy : rabs (y - fx) ≤ ν * rabs fx) :
    rabs (y - fx') ≤ ν * (rabs fx' + Lip * δ) + Lip * δ := by
  have t1 := rabs_add_le (y - fx) (fx - fx')
  have t2 := rabs_add_le fx' (fx - fx')
  have e1 : y - fx' = (y - fx) + (fx - fx') := by grind
  have e2 : fx = fx' + (fx - fx') := by grind
  have h3 : rabs fx ≤ rabs fx' + Lip * δ := by rw [e2]; grind
  have h4 := Rat.mul_le_mul_of_nonneg_left h3 hν
  rw [e1]; grind

/-- What a cheater gains inside the table radius: an accepted output is within
`r + Lip·δ` of the true value, where `r` is the stored radius. -/
theorem lookup_accepted_near {fx fx' y r Lip δ : Rat}
    (hf : rabs (fx - fx') ≤ Lip * δ) (hy : rabs (y - fx') ≤ r) : rabs (y - fx) ≤ r + Lip * δ := by
  have := rabs_add_le (y - fx') (fx' - fx)
  have e : y - fx = (y - fx') + (fx' - fx) := by grind
  have : rabs (fx' - fx) = rabs (fx - fx') := rabs_sub_comm _ _
  rw [e]; grind

/-! ## 5. Round-by-round soundness

A sumcheck (and the random-point test of a multilinear identity) is a sequence of rounds.  In
each round the verifier draws a challenge from the field `F`; given everything so far, a false
claim survives the round only on a "bad" set of challenges (the roots of the difference
between the prover's polynomial and the true one).  `failP` is the probability that some round
lands on a bad challenge, with the bad sets chosen adaptively from the history. -/

theorem div_nonneg' {a b : Rat} (ha : 0 ≤ a) (hb : 0 < b) : 0 ≤ a / b := by
  rw [Rat.div_def]; exact Rat.mul_nonneg ha (Rat.le_of_lt (Rat.inv_pos.mpr hb))

theorem div_le_div_right' {a c b : Rat} (h : a ≤ c) (hb : 0 < b) : a / b ≤ c / b := by
  rw [Rat.div_def, Rat.div_def]; exact mul_le_mul_r h (Rat.le_of_lt (Rat.inv_pos.mpr hb))

section Rounds
variable {α : Type}

/-- Number of challenges in `F` that are bad for history `pre`. -/
def badCount (F : List α) (bad : List α → α → Bool) (pre : List α) : Rat :=
  rcount (bad pre) F

/-- Probability that a run of `n` rounds starting from history `pre` hits a bad challenge. -/
def failP (F : List α) (bad : List α → α → Bool) : Nat → List α → Rat
  | 0, _ => 0
  | n + 1, pre => lsum (F.map fun c => if bad pre c then 1 else failP F bad n (pre ++ [c])) / rlen F

theorem rcount_eq_lsum (E : α → Bool) : ∀ L : List α,
    rcount E L = lsum (L.map fun x => if E x then 1 else 0)
  | [] => by simp [rcount, lsum]
  | x :: L => by simp only [rcount, List.map, lsum]; rw [rcount_eq_lsum E L]

theorem failP_nonneg (F : List α) (bad : List α → α → Bool) (hF : 0 < rlen F) :
    ∀ n pre, 0 ≤ failP F bad n pre
  | 0, _ => by simp [failP]
  | n + 1, pre => by
      simp only [failP]
      have h := lsum_map_nonneg F (f := fun c => if bad pre c then 1 else failP F bad n (pre ++ [c]))
        (fun c _ => by
          split
          · grind
          · exact failP_nonneg F bad hF n _)
      exact div_nonneg' h hF

/-- **Union bound over rounds.**  If every history leaves at most `d` bad challenges, a false
claim survives `n` rounds with probability at most `n·d/|F|`. -/
theorem fail_bound (F : List α) (bad : List α → α → Bool) {d : Rat} (hF : 0 < rlen F)
    (hd : ∀ pre, badCount F bad pre ≤ d) : ∀ n pre, failP F bad n pre ≤ n * d / rlen F
  | 0, _ => by simp [failP]; grind
  | n + 1, pre => by
      simp only [failP]
      have ih := fail_bound F bad hF hd n
      have h1 : lsum (F.map fun c => if bad pre c then 1 else failP F bad n (pre ++ [c]))
          ≤ lsum (F.map fun c => (if bad pre c then (1 : Rat) else 0) + n * d / rlen F) := by
        apply lsum_map_le
        intro c _
        have := ih (pre ++ [c])
        have := failP_nonneg F bad hF n (pre ++ [c])
        split <;> grind
      rw [lsum_map_add, lsum_map_const, ← rcount_eq_lsum] at h1
      have h2 := hd pre
      unfold badCount at h2
      have e : n * d / rlen F * rlen F = n * d := by
        have : rlen F ≠ 0 := by grind
        grind
      have h3 : lsum (F.map fun c => if bad pre c then 1 else failP F bad n (pre ++ [c]))
          ≤ ((n + 1 : Nat) : Rat) * d := by push_cast; grind
      have hr : 0 < rlen F := hF
      exact div_le_div_right' h3 hr

end Rounds

/-- **The reference proof's error.**  At most 1,634 matrix products per audited step (the
inventory in `est_zk.py`), two sumchecks each (the product and `|A|·|B|`), at most 64 rounds
of degree at most 2 per sumcheck including the random-point test, over the field of size
`2^127 - 1`: by `fail_bound` the error is `1634·2·64·2/(2^127-1)`, and this says it is below
`2^-100` (cleared of denominators). -/
theorem sumcheck_error : 1634 * 2 * 64 * 2 * 2 ^ 100 < 2 ^ 127 - 1 := by decide

/-! ## 6. Detection and deterrence -/

/-- **Drawn micro-batches.**  A deviation in `b` of the `nb` micro-batches of the drawn step is
inside at least one of `s + 1` independent uniform draws with probability at least `b/nb`. -/
theorem microbatch_catch {b nb : Nat} (hnb : 0 < nb) (hb : b ≤ nb) (s : Nat) :
    (b : Rat) / nb ≤ 1 - (1 - (b : Rat) / nb) ^ (s + 1) := by
  have hn : (0 : Rat) < nb := by
    have := (Rat.natCast_lt_natCast (a := 0) (b := nb)).mpr hnb; grind
  have h0 : (0 : Rat) ≤ (b : Rat) / nb :=
    div_nonneg' (by have := (Rat.natCast_le_natCast (a := 0) (b := b)).mpr (Nat.zero_le b); grind) hn
  have h1 : (b : Rat) / nb ≤ 1 := by
    have hb' : (b : Rat) ≤ nb := Rat.natCast_le_natCast.mpr hb
    have := div_le_div_right' hb' hn
    have e : (nb : Rat) / nb = 1 := by
      rw [Rat.div_def]; exact Rat.mul_inv_cancel _ (by grind)
    grind
  exact one_sub_pow_ge h0 h1 s

/-- Independent stages multiply: lower bounds on each stage give a lower bound on all three
(step drawn, micro-batch drawn, cryptography holds). -/
theorem stages_lower {q1 q2 q3 p1 p2 p3 : Rat} (h1 : 0 ≤ q1) (h2 : 0 ≤ q2) (h3 : 0 ≤ q3)
    (e1 : q1 ≤ p1) (e2 : q2 ≤ p2) (e3 : q3 ≤ p3) : q1 * q2 * q3 ≤ p1 * p2 * p3 := by
  have a := mul_le_mul_r e1 h2
  have b := Rat.mul_le_mul_of_nonneg_left e2 (by grind : 0 ≤ p1)
  have c := mul_le_mul_r e3 (Rat.mul_nonneg (by grind : (0 : Rat) ≤ p1) h2)
  have d := Rat.mul_le_mul_of_nonneg_left e3 (Rat.mul_nonneg (by grind : (0 : Rat) ≤ p1) (by grind : (0 : Rat) ≤ p2))
  have f := mul_le_mul_r (by grind : q1 * q2 ≤ p1 * p2) h3
  grind

/-- **Bernoulli's inequality** `(1-h)^S ≥ 1 - S·h`, so `S` draws that each hit with
probability `h` hit at least once with probability at most `S·h` (the union bound). -/
theorem bernoulli_lower {h : Rat} (h0 : 0 ≤ h) (h1 : h ≤ 1) : ∀ S : Nat,
    1 - (S : Rat) * h ≤ (1 - h) ^ S
  | 0 => by rw [Rat.pow_zero]; grind
  | S + 1 => by
      have ih := bernoulli_lower h0 h1 S
      rw [Rat.pow_succ]
      have hp := pow_nonneg' (by grind : 0 ≤ 1 - h) S
      push_cast
      by_cases hc : 0 ≤ 1 - (S : Rat) * h
      · have := mul_le_mul_r ih (by grind : 0 ≤ 1 - h)
        have := Rat.mul_nonneg (Rat.mul_nonneg (by have := (Rat.natCast_le_natCast (a := 0) (b := S)).mpr (Nat.zero_le S); grind : (0 : Rat) ≤ S) h0) h0
        grind
      · have := Rat.mul_nonneg hp (by grind : 0 ≤ 1 - h)
        grind

/-- **Today's audit and one wrong value.**  The sampled audit draws `2M` sites, each in a
uniformly chosen tensor of `M`; one wrong value in a tensor of `n` elements is hit by a draw
with probability `1/(M·n)`, so all draws together catch it with probability at most `2/n`. -/
theorem today_single_value {M n : Nat} (hM : 0 < M) (hn : 0 < n) :
    1 - (1 - 1 / ((M : Rat) * n)) ^ (2 * M) ≤ 2 / (n : Rat) := by
  have hM' : (0 : Rat) < M := by
    have := (Rat.natCast_lt_natCast (a := 0) (b := M)).mpr hM; grind
  have hn' : (0 : Rat) < n := by
    have := (Rat.natCast_lt_natCast (a := 0) (b := n)).mpr hn; grind
  have hMn : (0 : Rat) < (M : Rat) * n := Rat.mul_pos hM' hn'
  have hh0 : (0 : Rat) ≤ 1 / ((M : Rat) * n) := div_nonneg' (by decide) hMn
  have hh1 : 1 / ((M : Rat) * n) ≤ 1 := by
    have h1 : (1 : Rat) ≤ M := by
      have := (Rat.natCast_le_natCast (a := 1) (b := M)).mpr hM; grind
    have h2 : (1 : Rat) ≤ n := by
      have := (Rat.natCast_le_natCast (a := 1) (b := n)).mpr hn; grind
    have h3 : (1 : Rat) ≤ (M : Rat) * n := by
      have := mul_le_mul_r h1 (by grind : (0 : Rat) ≤ n); grind
    rw [Rat.div_def, Rat.one_mul]
    have hi : 0 < ((M : Rat) * n)⁻¹ := Rat.inv_pos.mpr hMn
    have e : ((M : Rat) * n) * ((M : Rat) * n)⁻¹ = 1 := Rat.mul_inv_cancel _ (by grind)
    have := mul_le_mul_r h3 (Rat.le_of_lt hi)
    grind
  have hb := bernoulli_lower hh0 hh1 (2 * M)
  have e : ((2 * M : Nat) : Rat) * (1 / ((M : Rat) * n)) = 2 / (n : Rat) := by
    push_cast
    have hM0 : (M : Rat) ≠ 0 := by grind
    have hn0 : (n : Rat) ≠ 0 := by grind
    grind
  grind

/-- **The gap, in numbers.**  The smallest trace tensor of the reference group has
`65,536 · 16 = 2^20` elements (the committed softmax statistics), so today one wrong value per
audited step is caught with probability at most `2^-19`.  With one proved micro-batch of 16
it is caught with probability at least `(1/16)(1 - 2^-100)`: more than 30,000 times as
often. -/
theorem sparse_gap : 30000 * (2 / (2 : Rat) ^ 20) < 1 / 16 * (1 - 1 / 2 ^ 100) := by grind

/-- **Collateral with a proof-based audit.**  The existing per-commitment collateral rule
(`Collateral.Sufficient`, unchanged) gives the margin `c < P·(1-ε)·(R+K)` whenever the true
cost is at most `(1-ε)·λ` times the declared cost (`λ = m/100`).  The sampled audit needed
`9/16·λ`. -/
theorem zk_margin_bridge {P m R C K : Nat} {c ε : Rat} (hS : Collateral.Sufficient P m R C K)
    (hP : 0 < P) (hR : 0 < R) (hε1 : ε < 1)
    (hc : c ≤ (1 - ε) * ((m : Rat) / 100) * C) :
    c < (P : Rat) / 10000 * (1 - ε) * ((R : Rat) + K) := by
  have h1 := Collateral.suff_cost hS
  have hq : ((m * (C * 10000) : Nat) : Rat) ≤ ((100 * (P * K) : Nat) : Rat) :=
    Rat.natCast_le_natCast.mpr h1
  have hPR : ((0 : Nat) : Rat) < ((P * R : Nat) : Rat) := Rat.natCast_lt_natCast.mpr (Nat.mul_pos hP hR)
  push_cast at hq hPR
  have hl : ((m : Rat) / 100) * C < (P : Rat) / 10000 * ((R : Rat) + K) := by
    grind
  have hpos : 0 < 1 - ε := by grind
  have := Rat.mul_lt_mul_of_pos_left hl hpos
  grind

/-- **Deviation never pays under the proof-based audit.**  Saving at most `c·z`, where `z` is
the fraction of (step, micro-batch) cells the worker deviates in; catch probability at least
`P·(1-ε)·z` (`microbatch_catch`, `stages_lower`, `fail_bound`); true cost at most `(1-ε)·λ`
times the declared cost.  No assumption about how a deviation spreads over tensors or elements
is needed. -/
theorem zk_audit_deters {P m R C K : Nat} {c saving PD z ε : Rat}
    (hS : Collateral.Sufficient P m R C K) (hP : 0 < P) (hR : 0 < R)
    (hε1 : ε < 1) (hc : c ≤ (1 - ε) * ((m : Rat) / 100) * C) (hz : 0 ≤ z)
    (hsave : saving ≤ c * z) (hPD : (P : Rat) / 10000 * (1 - ε) * z ≤ PD) :
    devPayoff R K c saving PD ≤ honPayoff R c ∧
      (0 < z → devPayoff R K c saving PD < honPayoff R c) := by
  have hm := zk_margin_bridge hS hP hR hε1 hc
  have hK : (0 : Rat) ≤ (K : Rat) := by
    have := (Rat.natCast_le_natCast (a := 0) (b := K)).mpr (Nat.zero_le K); grind
  have hR' : (0 : Rat) ≤ (R : Rat) := by
    have := (Rat.natCast_le_natCast (a := 0) (b := R)).mpr (Nat.zero_le R); grind
  exact deviation_never_pays (P := (P : Rat) / 10000) (b := 1 - ε) hz hsave hPD (by grind)
    (by grind)

/-- With `λ = 3` the tolerated cost under-report rises from `1.6875` (sampled audit) to
`3·(1 - 2^-100)`. -/
theorem tolerance_gain : (9 / 16 : Rat) * 3 < (1 - 1 / 2 ^ 100) * 3 := by grind

/-! ## 7. Who has to be honest -/

/-- Logical existence only. No construction or cost bound for a witness. -/
theorem exists_failing_check (checks : List Bool) (h : checks.all id = false) :
    ∃ b ∈ checks, b = false := by
  induction checks with
  | nil => simp at h
  | cons x xs ih =>
      cases x with
      | false => exact ⟨false, by simp, rfl⟩
      | true =>
          simp only [List.all_cons, id, Bool.true_and] at h
          rcases ih h with ⟨b, hb, hb'⟩
          exact ⟨b, by simp [hb], hb'⟩

/-- Compare a hypothetical four-vote majority with a system in which a single
honest challenger can prove a fraud directly. These are independent draws.
Actual draws are without replacement and need five matching votes out of
seven. Three silent members can block a verdict (see live_quorum_boundary). -/
theorem committee_capture :
    (35 : Rat) * (1 / 3) ^ 4 * (2 / 3) ^ 3 + 21 * (1 / 3) ^ 5 * (2 / 3) ^ 2
      + 7 * (1 / 3) ^ 6 * (2 / 3) + (1 / 3) ^ 7 = 379 / 2187 ∧
    ((1 : Rat) / 3) ^ 7 = 1 / 2187 := by
  constructor <;> grind

/-- Illustrative independent draws only. With p=1/3, distinguish at least
    five dishonest votes from at least three potential blockers. -/
theorem iid_vote_tails :
    21 * 4 + 7 * 2 + 1 = (99 : Nat) ∧
    35 * 16 + 35 * 8 + 99 = (939 : Nat) ∧ 3^7 = (2187 : Nat) := by decide

#print axioms iid_vote_tails

end FlchainFormal.ZkAudit

#print axioms FlchainFormal.ZkAudit.crt_lift
#print axioms FlchainFormal.ZkAudit.reference_no_wrap
#print axioms FlchainFormal.ZkAudit.dyadic_lift
#print axioms FlchainFormal.ZkAudit.envelope_iff_audit
#print axioms FlchainFormal.ZkAudit.envelope_passes
#print axioms FlchainFormal.ZkAudit.entry_sound
#print axioms FlchainFormal.ZkAudit.lookup_accepted_near
#print axioms FlchainFormal.ZkAudit.fail_bound
#print axioms FlchainFormal.ZkAudit.sumcheck_error
#print axioms FlchainFormal.ZkAudit.sparse_gap
#print axioms FlchainFormal.ZkAudit.zk_audit_deters
#print axioms FlchainFormal.ZkAudit.exists_failing_check
#print axioms FlchainFormal.ZkAudit.committee_capture
