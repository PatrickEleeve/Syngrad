import FlchainFormal.MoE

/-!
# Slow home networks: quorum finalization and compressed sync (ADR 0091)

Design study for members whose links are far below 100 Mbit/s, proposed in
`docs/adr/0091-moe-quorum-finalization-and-compressed-sync.md`. No runtime,
protocol or client change. Three proposals:

1. **Compressed pseudo-gradients with error feedback.**  A trainer sends
   `Q(x + e)` and keeps the residual `e' = x + e - Q(x + e)` as derived state.
   Whatever the quantizer, the sum of what was sent equals the sum of the true
   updates up to the first and last residual (`ef_telescope`), and the residual
   stays within the quantizer's error bound (`ef_residual_bounded`), so error does
   not build up over rounds (`ef_no_drift`). Without feedback it can
   (`naive_drift`). The message and the residual are a deterministic function of
   committed data, so a site check can test them (`ef_site_sound`), and a
   sampled check of `t` coordinates misses a fraction `p` of wrong coordinates
   with probability at most `1 / (1 + t·p)` (`miss_bernoulli`).
2. **Quorum finalization with the ADR 0090 penalty kept for releases.**  A round
   finalizes when at least `k` of its members kept their obligations. A late
   member of a finalized round loses its own reward and is not slashed
   (`quorum_late_loses_only_reward`); keepers are paid in full either way
   (`quorum_keeper_paid`); honest keepers that reach `k` cannot be pushed into a
   release by anyone (`honest_quorum_cannot_be_released`); a member that stalls
   a released round is still slashed `π` (`quorum_release_staller_slashed`). An
   honest member with an unreliable link is never worse off than under ADR 0090
   alone (`quorum_late_ge_adr`, `quorum_bar_lower`), and the share of rounds
   that land is at least that of the all-of-`n` rule (`quorum_lands_more`).
3. **Bandwidth tiers with a margin.**  A member admitted to a tier because its
   declared rate covers the payload with a margin `μ` still delivers before the
   deadline as long as its real rate stays above `1/μ` of what it declared
   (`tier_deadline_met`).
-/

namespace FlchainFormal.Bandwidth

open FlchainFormal.MoE

/-! ## 1. Error feedback -/

/-- Run error feedback over a sequence of per-round updates of one coordinate,
in fixed-point integers. Returns the messages sent and the final residual. -/
def efRun (Q : Int → Int) : Int → List Int → List Int × Int
  | e, [] => ([], e)
  | e, x :: xs =>
      let m := Q (x + e)
      let r := efRun Q (x + e - m) xs
      (m :: r.1, r.2)

/-- What was sent plus what is still held equals what was produced plus the
starting residual. -/
theorem ef_telescope (Q : Int → Int) :
    ∀ (e : Int) (xs : List Int), (efRun Q e xs).1.sum + (efRun Q e xs).2 = xs.sum + e
  | e, [] => by simp [efRun]
  | e, x :: xs => by
      have ih := ef_telescope Q (x + e - Q (x + e)) xs
      simp only [efRun, List.sum_cons]
      omega

/-- The residual never leaves the quantizer's error band. -/
theorem ef_residual_bounded (Q : Int → Int) (ε : Int)
    (hQ : ∀ y, y - Q y ≤ ε ∧ Q y - y ≤ ε) :
    ∀ (e : Int) (xs : List Int), -ε ≤ e → e ≤ ε →
      -ε ≤ (efRun Q e xs).2 ∧ (efRun Q e xs).2 ≤ ε
  | e, [], h1, h2 => by simp [efRun]; omega
  | e, x :: xs, _, _ => by
      have hq := hQ (x + e)
      have ih := ef_residual_bounded Q ε hQ (x + e - Q (x + e)) xs (by omega) (by omega)
      simpa [efRun] using ih

/-- **No drift.**  Starting from a zero residual, the total sent differs from the
total produced by at most one quantization error, however many rounds pass. -/
theorem ef_no_drift (Q : Int → Int) (ε : Int) (hQ : ∀ y, y - Q y ≤ ε ∧ Q y - y ≤ ε)
    (hε : 0 ≤ ε) (xs : List Int) :
    xs.sum - (efRun Q 0 xs).1.sum ≤ ε ∧ (efRun Q 0 xs).1.sum - xs.sum ≤ ε := by
  have t := ef_telescope Q 0 xs
  have b := ef_residual_bounded Q ε hQ 0 xs (by omega) hε
  omega

/-- Quantizing to multiples of 4 (rounding toward zero for non-negative values). -/
def q4 (y : Int) : Int := 4 * (y / 4)

/-- BREAK: without error feedback, the same quantizer loses every small update:
`n` updates of `1` arrive as `0`, so the error grows with the number of rounds. -/
theorem naive_drift (n : Nat) : ((List.replicate n (1 : Int)).map q4).sum = 0 ∧
    (List.replicate n (1 : Int)).sum = n := by
  induction n with
  | zero => simp
  | succ n ih =>
      refine ⟨?_, ?_⟩
      · simp only [List.replicate_succ, List.map_cons, List.sum_cons]
        have : q4 1 = 0 := by decide
        rw [this, ih.1]; rfl
      · simp only [List.replicate_succ, List.sum_cons, ih.2]; omega

/-- With error feedback the same quantizer keeps the error below one step of 4. -/
theorem q4_band : ∀ y, y - q4 y ≤ 3 ∧ q4 y - y ≤ 3 := by
  intro y; unfold q4; omega

theorem ef_q4_no_drift (n : Nat) :
    (List.replicate n (1 : Int)).sum - (efRun q4 0 (List.replicate n 1)).1.sum ≤ 3 :=
  (ef_no_drift q4 3 q4_band (by decide) _).1

/-- A site check for one coordinate: the message and new residual must be what
the committed update and residual determine. -/
def efSiteOk (Q : Int → Int) (x e m e' : Int) : Prop := m = Q (x + e) ∧ e' = x + e - m

/-- A passing site is exactly the honest computation. -/
theorem ef_site_sound (Q : Int → Int) (x e m e' : Int) :
    efSiteOk Q x e m e' ↔ m = Q (x + e) ∧ e' = x + e - Q (x + e) := by
  unfold efSiteOk
  constructor
  · rintro ⟨h1, h2⟩; subst h1; exact ⟨rfl, h2⟩
  · rintro ⟨h1, h2⟩; subst h1; exact ⟨rfl, h2⟩

/-- **Sampling bound.**  If a fraction `p` of coordinates is wrong and `t`
coordinates are drawn independently, all of them miss with probability
`(1 - p)^t`, and `(1 - p)^t · (1 + t·p) ≤ 1`. -/
theorem miss_bernoulli (p : Rat) (h0 : 0 ≤ p) (h1 : p ≤ 1) :
    ∀ t : Nat, (1 - p) ^ t * (1 + (t : Rat) * p) ≤ 1
  | 0 => by simp; decide +kernel
  | t + 1 => by
      have ih := miss_bernoulli p h0 h1 t
      have hq : (0 : Rat) ≤ 1 - p := by grind
      have hpow : (0 : Rat) ≤ (1 - p) ^ t := Rat.pow_nonneg hq
      have step : (1 - p) * (1 + ((t + 1 : Nat) : Rat) * p) ≤ 1 + (t : Rat) * p := by
        have hpp : (0 : Rat) ≤ ((t + 1 : Nat) : Rat) * (p * p) :=
          Rat.mul_nonneg (by exact_mod_cast Nat.zero_le _) (Rat.mul_nonneg h0 h0)
        have e : (1 - p) * (1 + ((t + 1 : Nat) : Rat) * p)
            = 1 + (t : Rat) * p - ((t + 1 : Nat) : Rat) * (p * p) := by
          push_cast; grind
        rw [e]; grind
      calc (1 - p) ^ (t + 1) * (1 + ((t + 1 : Nat) : Rat) * p)
          = (1 - p) ^ t * ((1 - p) * (1 + ((t + 1 : Nat) : Rat) * p)) := by
            rw [Rat.pow_succ, Rat.mul_assoc]
        _ ≤ (1 - p) ^ t * (1 + (t : Rat) * p) := Rat.mul_le_mul_of_nonneg_left step hpow
        _ ≤ 1 := ih

/-! ## 2. Quorum finalization -/

/-- Pay under quorum finalization. The round finalizes when at least `k` members
kept their obligations: keepers get `R`, late members get nothing and are not
slashed. Otherwise it is released as in ADR 0090 with `κ = R`: keepers get `R`,
stallers are slashed `π`. -/
def memberPayQ (R π k : Nat) (L : List Bool) (kept : Bool) : Int :=
  if kept then (R : Int) else if k ≤ keepers L then 0 else -(π : Int)

theorem quorum_keeper_paid (R π k : Nat) (L : List Bool) :
    memberPayQ R π k L true = R := by simp [memberPayQ]

theorem quorum_late_loses_only_reward (R π k : Nat) (L : List Bool) (h : k ≤ keepers L) :
    memberPayQ R π k L false = 0 := by simp [memberPayQ, h]

theorem quorum_release_staller_slashed (R π k : Nat) (L : List Bool) (h : keepers L < k) :
    memberPayQ R π k L false = -(π : Int) := by
  simp [memberPayQ]; omega

/-- A late member is never worse off than under ADR 0090 alone, where it is
always counted as a staller. -/
theorem quorum_late_ge_adr (R κ π k : Nat) (L : List Bool) :
    memberPay R κ π L false ≤ memberPayQ R π k L false := by
  unfold memberPay memberPayQ
  simp only [Bool.false_eq_true, ↓reduceIte]
  split <;> omega

theorem keepers_append (A B : List Bool) : keepers (A ++ B) = keepers A + keepers B := by
  simp [keepers, List.count_append]

theorem keepers_replicate_true (h : Nat) : keepers (List.replicate h true) = h := by
  simp [keepers]

/-- **A minority cannot force a release.**  If `h ≥ k` honest members keep their
obligations, the round finalizes whatever the other seats do. -/
theorem honest_quorum_cannot_be_released (h k : Nat) (A : List Bool) (hk : k ≤ h) :
    k ≤ keepers (List.replicate h true ++ A) := by
  rw [keepers_append, keepers_replicate_true]; omega

/-- Expected pay times `10_000²` of an honest member that is late with probability
`q` (bps), and whose lateness coincides with a released round with conditional
probability `r` (bps). ADR 0090 alone is the case `r = 10_000`. -/
def honestPayoffQ (q r w π c : Nat) : Int :=
  (((10000 - q) * 10000 * w : Nat) : Int) - ((q * r * π : Nat) : Int)
    - ((100000000 * c : Nat) : Int)

theorem quorum_payoff_iff (q r w π c : Nat) :
    0 < honestPayoffQ q r w π c ↔ 100000000 * c + q * r * π < (10000 - q) * 10000 * w := by
  unfold honestPayoffQ; omega

/-- The participation bar under quorum is never higher than under ADR 0090 alone
(`honest_payoff_with_miss_iff` in `MoE.lean`). -/
theorem quorum_bar_lower (q r w π c : Nat) (hr : r ≤ 10000) :
    10000 * honestPayoffMiss q w π c ≤ honestPayoffQ q r w π c := by
  unfold honestPayoffMiss honestPayoffQ
  have h1 : q * r * π ≤ 10000 * (q * π) := by
    have := Nat.mul_le_mul_right π (Nat.mul_le_mul_left q hr)
    have e : q * 10000 * π = 10000 * (q * π) := by rw [Nat.mul_comm q 10000, Nat.mul_assoc]
    exact e ▸ this
  have e1 : (10000 - q) * 10000 * w = 10000 * ((10000 - q) * w) := by
    rw [Nat.mul_comm (10000 - q) 10000, Nat.mul_assoc]
  have e3 : 100000000 * c = 10000 * (10000 * c) := by rw [← Nat.mul_assoc]
  rw [e1, e3]
  have h2 := Int.ofNat_le.mpr h1
  rw [Int.natCast_mul 10000 (q * π)] at h2
  rw [Int.natCast_mul 10000 ((10000 - q) * w), Int.natCast_mul 10000 (10000 * c)]
  generalize (((10000 - q) * w : Nat) : Int) = A at *
  generalize ((q * π : Nat) : Int) = B at *
  generalize ((q * r * π : Nat) : Int) = B' at *
  generalize ((10000 * c : Nat) : Int) = C at *
  omega

/-- When the conditional release probability is `0`, a late member loses only its
own reward: the bar is `(1 - q)·w > c`, with no penalty term. -/
theorem quorum_bar_no_release (q w π c : Nat) :
    0 < honestPayoffQ q 0 w π c ↔ 10000 * c < (10000 - q) * w := by
  rw [quorum_payoff_iff]
  simp only [Nat.mul_zero, Nat.zero_mul, Nat.add_zero]
  have e1 : (10000 - q) * 10000 * w = 10000 * ((10000 - q) * w) := by
    rw [Nat.mul_comm (10000 - q) 10000, Nat.mul_assoc]
  have e3 : 100000000 * c = 10000 * (10000 * c) := by
    rw [← Nat.mul_assoc]
  rw [e1, e3]
  exact Nat.mul_lt_mul_left (by decide)

/-- Probability that at least `k` of `n` independent members are on time, each
with probability `p`. -/
def atLeast (p : Rat) : Nat → Nat → Rat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => p * atLeast p n k + (1 - p) * atLeast p n (k + 1)

theorem atLeast_bounds (p : Rat) (h0 : 0 ≤ p) (h1 : p ≤ 1) :
    ∀ n k, 0 ≤ atLeast p n k ∧ atLeast p n k ≤ 1
  | _, 0 => by simp only [atLeast]; exact ⟨by decide, by decide⟩
  | 0, _ + 1 => by simp only [atLeast]; exact ⟨by decide, by decide⟩
  | n + 1, k + 1 => by
      obtain ⟨a0, a1⟩ := atLeast_bounds p h0 h1 n k
      obtain ⟨b0, b1⟩ := atLeast_bounds p h0 h1 n (k + 1)
      have hq : (0 : Rat) ≤ 1 - p := by grind
      have x0 := Rat.mul_nonneg h0 a0
      have y0 := Rat.mul_nonneg hq b0
      have x1 : p * atLeast p n k ≤ p * 1 := Rat.mul_le_mul_of_nonneg_left a1 h0
      have y1 : (1 - p) * atLeast p n (k + 1) ≤ (1 - p) * 1 :=
        Rat.mul_le_mul_of_nonneg_left b1 hq
      simp only [atLeast]
      constructor <;> grind

theorem atLeast_zero_of_gt (p : Rat) : ∀ n k, n < k → atLeast p n k = 0
  | _, 0, h => absurd h (Nat.not_lt_zero _)
  | 0, _ + 1, _ => by simp [atLeast]
  | n + 1, k + 1, h => by
      simp only [atLeast]
      rw [atLeast_zero_of_gt p n k (by omega), atLeast_zero_of_gt p n (k + 1) (by omega)]
      grind

/-- All `n` on time: the ADR 0090 rule lands with probability `p^n`. -/
theorem atLeast_all (p : Rat) : ∀ n, atLeast p n n = p ^ n
  | 0 => by simp [atLeast]
  | n + 1 => by
      simp only [atLeast]
      rw [atLeast_all p n, atLeast_zero_of_gt p n (n + 1) (by omega), Rat.pow_succ]
      grind

/-- Asking for one more on-time member never raises the landing probability. -/
theorem atLeast_antitone_succ (p : Rat) (h0 : 0 ≤ p) (h1 : p ≤ 1) :
    ∀ n k, atLeast p n (k + 1) ≤ atLeast p n k
  | 0, k => by
      cases k with
      | zero => show (0 : Rat) ≤ 1; decide
      | succ k => show (0 : Rat) ≤ 0; decide
  | n + 1, 0 => by
      have := (atLeast_bounds p h0 h1 (n + 1) 1).2
      simpa [atLeast] using this
  | n + 1, k + 1 => by
      have a := atLeast_antitone_succ p h0 h1 n k
      have b := atLeast_antitone_succ p h0 h1 n (k + 1)
      have hq : (0 : Rat) ≤ 1 - p := by grind
      have x := Rat.mul_le_mul_of_nonneg_left a h0
      have y := Rat.mul_le_mul_of_nonneg_left b hq
      simp only [atLeast]
      grind

theorem atLeast_antitone (p : Rat) (h0 : 0 ≤ p) (h1 : p ≤ 1) (n k : Nat) :
    ∀ j, atLeast p n (k + j) ≤ atLeast p n k
  | 0 => by simp
  | j + 1 => by
      have := atLeast_antitone_succ p h0 h1 n (k + j)
      have ih := atLeast_antitone p h0 h1 n k j
      rw [← Nat.add_assoc]
      exact Rat.le_trans this ih

/-- **Quorum lands more often.**  For any quorum `k ≤ n`, rounds land at least as
often as under the all-of-`n` rule. -/
theorem quorum_lands_more (p : Rat) (h0 : 0 ≤ p) (h1 : p ≤ 1) (n k : Nat) (hk : k ≤ n) :
    p ^ n ≤ atLeast p n k := by
  have := atLeast_antitone p h0 h1 n k (n - k)
  rw [Nat.add_sub_cancel' hk, atLeast_all] at this
  exact this

/-- Five replicas, each late one time in ten: all five on time `59.049%`, three
of five `99.144%`. -/
theorem five_replicas_example :
    atLeast (9/10) 5 5 = 59049 / 100000 ∧ atLeast (9/10) 5 3 = 99144 / 100000 :=
  ⟨by decide +kernel, by decide +kernel⟩

/-! ## 3. Bandwidth tiers -/

/-- **Tier deadline.**  A member is admitted to a tier when its declared rate `B`
(bytes per second) carries the payload `S` within the window `W` with a margin
`μ`: `μ·S ≤ B·W`. If its real rate `a` stays at or above `B/μ` (`B ≤ μ·a`),
the payload arrives within the window. -/
theorem tier_deadline_met (S B W a μ : Nat) (hμ : 0 < μ)
    (hadm : μ * S ≤ B * W) (hreal : B ≤ μ * a) : S ≤ a * W := by
  have h : μ * S ≤ μ * (a * W) := by
    calc μ * S ≤ B * W := hadm
      _ ≤ (μ * a) * W := Nat.mul_le_mul_right W hreal
      _ = μ * (a * W) := Nat.mul_assoc μ a W
  exact Nat.le_of_mul_le_mul_left h hμ

/-- Given our own delay, at most two of four peers arrive. Each arrives
    independently with probability 9/10. A shared outage can instead make
    the conditional release probability one. -/
theorem conditional_release_example :
    1 + 4 * 9 + 6 * 9^2 = (523 : Nat) ∧
    0 < honestPayoffQ 1000 523 100000 400000 87907 ∧
    honestPayoffQ 1000 523 100000 400000 87908 = 0 ∧
    honestPayoffQ 1000 10000 100000 400000 87907 < 0 := by decide

/-- Resolve the staged residual once using the finalized inclusion record. -/
def resolveResidual (included : Bool) (prior staged : Int) : Int :=
  if included then staged else prior

theorem dropped_retry (prior staged : Int) :
    resolveResidual false (resolveResidual false prior staged) staged = prior := rfl

/-- A residual of one carried to a second step cancels for equal weights only. -/
theorem variable_weight_counterexample :
    (1 : Int) * (1 - 0) + 2 * (0 - 1) ≠ 0 := by decide

#print axioms conditional_release_example
#print axioms dropped_retry
#print axioms variable_weight_counterexample

end FlchainFormal.Bandwidth

section Axioms
open FlchainFormal.Bandwidth
#print axioms ef_telescope
#print axioms ef_residual_bounded
#print axioms ef_no_drift
#print axioms naive_drift
#print axioms q4_band
#print axioms ef_q4_no_drift
#print axioms ef_site_sound
#print axioms miss_bernoulli
#print axioms quorum_keeper_paid
#print axioms quorum_late_loses_only_reward
#print axioms quorum_release_staller_slashed
#print axioms quorum_late_ge_adr
#print axioms honest_quorum_cannot_be_released
#print axioms quorum_payoff_iff
#print axioms quorum_bar_lower
#print axioms quorum_bar_no_release
#print axioms atLeast_bounds
#print axioms atLeast_all
#print axioms quorum_lands_more
#print axioms five_replicas_example
#print axioms tier_deadline_met
end Axioms
