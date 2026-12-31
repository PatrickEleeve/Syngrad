import FlchainFormal.Params

/-!
# Audit selection (the lottery) and audit-committee sampling

Slice of the FL-PoW audit-economics formalisation. Transcribed from
`chain/pallets/fl-pow/src/{vrf.rs,lib.rs}` and `chain/runtime/src/lib.rs` at
commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469` (runtime spec 52). Line
numbers refer to that commit.

Rechecked against runtime spec 54 / FL protocol 13 at `91bc0ea` (the chain
sources are unchanged since `b4a5dee`). `derive_delayed_audit_output`,
`resolve_audit_selections`, `audit_entropy`, `draw_audit_committee`,
`draw_challenge_committee`, `close_audit_vote`, `close_audit_challenge`,
`challenge_audit_verdict`, `commit_audit_reveal`, `finalize_audit` and
`prune_settled_audit_votes` are byte-identical to `22d75cf`, and the runtime
constants have the same values, so every theorem here holds for spec 54.
Two spec 53 changes touch the exits of §4 without changing their
classification: `retry_audit_committee` now checks the timeout before it
requires the beacon and policy snapshot, so `committeeTimeout` is also
reached by an audit with no pinned entropy (spec 52 kept it pending, see
`Lifecycle.retry_without_policy`), and `on_audit_resolved` tallies a
verdict only for a task with a recorded contribution
(`Slashing.tally54_failures`).

Citation convention: a bare `lib.rs:N` means `chain/pallets/fl-pow/src/lib.rs`;
the runtime file is always written `runtime lib.rs:N`.

Everything here is a COUNTING model: probabilities are never used, only the
number of outcomes of a finite space that satisfy a predicate, and fractions
are compared after cross-multiplication. Cryptography (sr25519 VRF uniqueness,
blake2-256 behaving like a random function) is never assumed globally; every
theorem that needs such an idealisation takes it as a named hypothesis.

Sections
* §0 counting primitives (`sumBelow`, `countBelow`, `countTuples`);
* §1 the selection predicate and its exact count;
* §2 grinding: the two-stage game, and what survives it;
* §3 committee capture (hypergeometric counts);
* §4 the tally, and what `challenge_audit_verdict` does and does not do;
* §5 effective audit probability and the collateral inequality.

Named assumptions (always hypotheses or stated model shapes, never `axiom`s)
* `BALANCED-MIXING` / uniform independent entropy — `no_grinding_uniform_entropy`;
* `IID-CANDIDATES`, `IID-IDENTITIES` — the grinding and Sybil counts;
* `UNIFORM-COMMITTEE` — every 7-subset of the eligible pool is one outcome;
* `HONEST-NEVER-LIES` — an honest verifier reveals the truth or abstains;
* `EVIDENCE-AVAILABLE` — honest verifiers can fetch the worker's envelope;
* `CHALLENGER` — an honest bonded verifier opens a challenge in time;
* `IND-BEACON` — selection and committee composition counted as a product.

Not modelled: the `u32 % len` pick bias of the committee draw, the runtime
fingerprint filter, the delegate bootstrap fallback committee, pool changes
between the base draw and a challenge, the audited-step indices (which the
same beacon also fixes), verifier bond economics, and all cryptography.
-/

namespace FlchainFormal.Selection

open FlchainFormal.Params

/-! ## §0 Counting primitives -/

/-- `sumBelow f n = f 0 + … + f (n-1)`. -/
def sumBelow (f : Nat → Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => sumBelow f n + f n

/-- Number of `i < n` with `p i`. -/
def countBelow (p : Nat → Bool) (n : Nat) : Nat :=
  sumBelow (fun i => if p i then 1 else 0) n

theorem sumBelow_congr {f g : Nat → Nat} :
    ∀ n, (∀ i, i < n → f i = g i) → sumBelow f n = sumBelow g n
  | 0, _ => rfl
  | n + 1, h => by
    simp only [sumBelow]
    rw [sumBelow_congr n (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self n)]

theorem sumBelow_zero : ∀ n, sumBelow (fun _ => 0) n = 0
  | 0 => rfl
  | n + 1 => by simp [sumBelow, sumBelow_zero n]

theorem sumBelow_eq_zero {f : Nat → Nat} (n : Nat) (h : ∀ i, i < n → f i = 0) :
    sumBelow f n = 0 := by
  rw [sumBelow_congr n h, sumBelow_zero]

theorem sumBelow_add (f g : Nat → Nat) :
    ∀ n, sumBelow (fun i => f i + g i) n = sumBelow f n + sumBelow g n
  | 0 => rfl
  | n + 1 => by
    simp only [sumBelow, sumBelow_add f g n]
    omega

theorem sumBelow_mono {f g : Nat → Nat} :
    ∀ n, (∀ i, i < n → f i ≤ g i) → sumBelow f n ≤ sumBelow g n
  | 0, _ => Nat.le_refl _
  | n + 1, h => by
    simp only [sumBelow]
    exact Nat.add_le_add (sumBelow_mono n (fun i hi => h i (Nat.lt_succ_of_lt hi)))
      (h n (Nat.lt_succ_self n))

theorem term_le_sumBelow (f : Nat → Nat) : ∀ n i, i < n → f i ≤ sumBelow f n
  | 0, _, h => absurd h (Nat.not_lt_zero _)
  | n + 1, i, h => by
    simp only [sumBelow]
    by_cases hi : i = n
    · subst hi; omega
    · have := term_le_sumBelow f n i (by omega)
      omega

/-- A sum with a single non-zero index. -/
theorem sumBelow_single (F : Nat → Nat) (a : Nat) :
    ∀ n, sumBelow (fun i => if i = a then F i else 0) n = if a < n then F a else 0
  | 0 => rfl
  | n + 1 => by
    simp only [sumBelow, sumBelow_single F a n]
    by_cases h1 : a < n
    · have h2 : ¬ n = a := by omega
      have h3 : a < n + 1 := by omega
      simp [h1, h2, h3]
    · by_cases h2 : n = a
      · subst h2; simp
      · have h3 : ¬ a < n + 1 := by omega
        simp [h1, h2, h3]

/-- Finite Fubini. -/
theorem sumBelow_swap (g : Nat → Nat → Nat) (m : Nat) :
    ∀ n, sumBelow (fun i => sumBelow (fun j => g i j) m) n
        = sumBelow (fun j => sumBelow (fun i => g i j) n) m
  | 0 => by simp [sumBelow, sumBelow_zero]
  | n + 1 => by
    simp only [sumBelow]
    rw [sumBelow_add (fun j => sumBelow (fun i => g i j) n) (fun j => g n j) m,
      sumBelow_swap g m n]

theorem sumBelow_indicator_mul (p : Nat → Bool) (c : Nat) :
    ∀ n, sumBelow (fun i => if p i then c else 0) n = countBelow p n * c
  | 0 => by simp [sumBelow, countBelow]
  | n + 1 => by
    have ih := sumBelow_indicator_mul p c n
    simp only [countBelow, sumBelow] at ih ⊢
    rw [ih, Nat.add_mul]
    cases p n <;> simp

theorem sumBelow_const (c : Nat) : ∀ n, sumBelow (fun _ => c) n = n * c
  | 0 => by simp [sumBelow]
  | n + 1 => by simp only [sumBelow, sumBelow_const c n]; rw [Nat.succ_mul]

theorem countBelow_congr {p q : Nat → Bool} (n : Nat) (h : ∀ i, i < n → p i = q i) :
    countBelow p n = countBelow q n :=
  sumBelow_congr n (fun i hi => by rw [h i hi])

theorem countBelow_mono {p q : Nat → Bool} (n : Nat)
    (h : ∀ i, i < n → p i = true → q i = true) : countBelow p n ≤ countBelow q n := by
  apply sumBelow_mono
  intro i hi
  cases hp : p i
  · simp
  · simp [h i hi hp]

theorem countBelow_le (p : Nat → Bool) : ∀ n, countBelow p n ≤ n
  | 0 => Nat.le_refl _
  | n + 1 => by
    have ih := countBelow_le p n
    simp only [countBelow, sumBelow] at ih ⊢
    cases p n <;> simp <;> omega

/-- The number of `s < n` with `s ≤ T` is `min n (T+1)`. -/
theorem countBelow_le_threshold (T : Nat) :
    ∀ n, countBelow (fun s => decide (s ≤ T)) n = min n (T + 1)
  | 0 => by simp [countBelow, sumBelow]
  | n + 1 => by
    have ih := countBelow_le_threshold T n
    simp only [countBelow, sumBelow] at ih ⊢
    rw [ih]
    by_cases h : n ≤ T
    · simp [h]; omega
    · simp [h]; omega

/-- **Counting is invariant under a bijection of the outcome space.**
`π` is a bijection of `[0, N)` with explicit inverse `inv`. -/
theorem countBelow_perm (p : Nat → Bool) (N : Nat) (π inv : Nat → Nat)
    (hπ : ∀ e, e < N → π e < N ∧ inv (π e) = e)
    (hinv : ∀ x, x < N → inv x < N ∧ π (inv x) = x) :
    countBelow (fun e => p (π e)) N = countBelow p N := by
  unfold countBelow
  have step1 : sumBelow (fun e => if p (π e) then 1 else 0) N
      = sumBelow (fun e => sumBelow
          (fun x => if x = π e then (if p x then 1 else 0) else 0) N) N := by
    apply sumBelow_congr
    intro e he
    rw [sumBelow_single (fun x => if p x then 1 else 0) (π e) N]
    simp [(hπ e he).1]
  have step2 : sumBelow (fun x => sumBelow
          (fun e => if x = π e then (if p x then 1 else 0) else 0) N) N
      = sumBelow (fun x => sumBelow
          (fun e => if e = inv x then (if p x then 1 else 0) else 0) N) N := by
    apply sumBelow_congr
    intro x hx
    apply sumBelow_congr
    intro e he
    by_cases h : x = π e
    · subst h
      simp [(hπ e he).2]
    · have : ¬ e = inv x := by
        intro h'
        apply h
        rw [h', (hinv x hx).2]
      simp [h, this]
  have step3 : sumBelow (fun x => sumBelow
          (fun e => if e = inv x then (if p x then 1 else 0) else 0) N) N
      = sumBelow (fun x => if p x then 1 else 0) N := by
    apply sumBelow_congr
    intro x hx
    rw [sumBelow_single (fun _ => if p x then 1 else 0) (inv x) N]
    simp [(hinv x hx).1]
  rw [step1, sumBelow_swap (fun e x => if x = π e then (if p x then 1 else 0) else 0) N N,
    step2, step3]

/-- Enumeration of all `k`-tuples over `[0, N)`: `countTuples N k P` is the number
of lists `t` of length `k` with entries below `N` that satisfy `P`. -/
def countTuples (N : Nat) : Nat → (List Nat → Bool) → Nat
  | 0, P => if P [] then 1 else 0
  | k + 1, P => sumBelow (fun d => countTuples N k (fun t => P (d :: t))) N

theorem countTuples_false (N : Nat) : ∀ k, countTuples N k (fun _ => false) = 0
  | 0 => rfl
  | k + 1 => by
    simp only [countTuples]
    exact sumBelow_eq_zero N (fun _ _ => countTuples_false N k)

theorem countTuples_true (N : Nat) : ∀ k, countTuples N k (fun _ => true) = N ^ k
  | 0 => rfl
  | k + 1 => by
    simp only [countTuples, countTuples_true N k]
    rw [sumBelow_const, Nat.pow_succ, Nat.mul_comm]

/-- Tuples all of whose entries satisfy `sel`: `(#sel)^k`. -/
theorem countTuples_all (N : Nat) (sel : Nat → Bool) :
    ∀ k, countTuples N k (fun t => t.all sel) = countBelow sel N ^ k
  | 0 => rfl
  | k + 1 => by
    simp only [countTuples]
    have h : ∀ d, countTuples N k (fun t => (d :: t).all sel)
        = if sel d then countBelow sel N ^ k else 0 := by
      intro d
      cases hd : sel d
      · have : (fun t : List Nat => (d :: t).all sel) = fun _ => false := by
          funext t; simp [List.all_cons, hd]
        rw [this, countTuples_false]; simp
      · have : (fun t : List Nat => (d :: t).all sel) = fun t => t.all sel := by
          funext t; simp [List.all_cons, hd]
        rw [this, countTuples_all N sel k]; simp
    rw [sumBelow_congr N (fun d _ => h d), sumBelow_indicator_mul, Nat.pow_succ, Nat.mul_comm]

/-- Tuples whose FIRST entry satisfies `sel` (the other `k` entries are free). -/
theorem countTuples_head (N : Nat) (sel : Nat → Bool) (k : Nat) :
    countTuples N (k + 1) (fun t => sel (t.headD 0)) = countBelow sel N * N ^ k := by
  simp only [countTuples]
  have h : ∀ d, countTuples N k (fun t => sel ((d :: t).headD 0))
      = if sel d then N ^ k else 0 := by
    intro d
    cases hd : sel d
    · have : (fun t : List Nat => sel ((d :: t).headD 0)) = fun _ => false := by
        funext t; simp [hd]
      rw [this, countTuples_false]; simp
    · have : (fun t : List Nat => sel ((d :: t).headD 0)) = fun _ => true := by
        funext t; simp [hd]
      rw [this, countTuples_true]; simp
  rw [sumBelow_congr N (fun d _ => h d), sumBelow_indicator_mul]

/-- Bounded universal quantifier, structurally recursive. -/
def allBelow (p : Nat → Bool) : Nat → Bool
  | 0 => true
  | n + 1 => allBelow p n && p n

theorem allBelow_spec (p : Nat → Bool) : ∀ n, allBelow p n = true → ∀ j, j < n → p j = true
  | 0, _, j, hj => absurd hj (Nat.not_lt_zero j)
  | n + 1, h, j, hj => by
    simp only [allBelow, Bool.and_eq_true] at h
    by_cases hjn : j = n
    · subst hjn; exact h.2
    · exact allBelow_spec p n h.1 j (by omega)

/-! ## §1 Selection arithmetic

The whole selection predicate, in order:

1. `derive_delayed_audit_output` (fl-pow `lib.rs:171-187`) hashes
   `(domain, worker, task, epoch, shard, vrf_pre_output, submitted_at, entropy)`
   with blake2-256 into 32 bytes.
2. `vrf::evaluate` (`vrf.rs:15-24`) reads the FIRST 8 BYTES big-endian as a
   `u64` `sample` and returns `Perbill::from_rational(sample, u64::MAX)`.
   In sp-arithmetic 28.0.1 that is `from_rational_with_rounding(.., Rounding::Down)`
   = `floor(10^9 * sample / (2^64 - 1))`, computed in `u128`
   (`per_things.rs:385-391, 699-722`; `rational.rs:294-319` instantiated by
   `impl_rrm!(u64, u128)` at `rational.rs:327`). No overflow:
   `10^9 * (2^64-1) < 2^128`. The reduction is a floor division, NOT a modulo,
   so there is no modulo bias; the bias comes from the floor plus `<=`.
3. `resolve_audit_selections` (`lib.rs:3740-3741`) selects iff
   `audit_score <= T::AuditProbability::get()`, a non-strict comparison of
   Perbill parts against `Perbill::from_percent(25)` (runtime `lib.rs:276`).
-/

/-- `u64::MAX`, the denominator handed to `Perbill::from_rational` (`vrf.rs:23`). -/
def u64Max : Nat := 18446744073709551615

/-- Number of distinct `u64` samples, `2^64` (`vrf.rs:22`, `u64::from_be_bytes`). -/
def u64Space : Nat := 18446744073709551616

/-- `Perbill::ACCURACY` = one billion parts. -/
def perbillOne : Nat := 1000000000

/-- `Perbill::from_percent(x)` = `min(x,100) * 10^9 / 100`, integer division
rounding DOWN (sp-arithmetic 28.0.1 `per_things.rs:739-741`). -/
def perbillFromPercent (x : Nat) : Nat := min x 100 * perbillOne / 100

/-- `AuditProbability: Perbill = Perbill::from_percent(25)` (runtime `lib.rs:276`). -/
def auditProbabilityParts : Nat := perbillFromPercent 25

theorem auditProbabilityParts_eq : auditProbabilityParts = 250000000 := by decide

/-- The Perbill constant fl-pow selects with and the basis-point constant
task-registry prices with (`AuditProbabilityBps`, runtime `lib.rs:601`) denote
the same rate. -/
theorem auditProbabilityParts_matches_bps :
    auditProbabilityParts * bpsDenom = auditProbabilityBps * perbillOne := by decide

/-- `vrf::evaluate` (`vrf.rs:15-24`): the audit score in Perbill parts,
`floor(10^9 * sample / u64::MAX)`. Rounds DOWN. -/
def evaluate (sample : Nat) : Nat := perbillOne * sample / u64Max

/-- `let selected = audit_score <= T::AuditProbability::get();`
(fl-pow `lib.rs:3740-3741`). Non-strict. -/
def auditSelected (sample : Nat) : Bool := decide (evaluate sample ≤ auditProbabilityParts)

/-- Largest selecting sample. -/
def selectionThreshold : Nat := 4611686036874131977

/-- Number of selecting `u64` samples. -/
def selectingSamples : Nat := 4611686036874131978

/-- The selection predicate is a plain threshold on the 64-bit sample. -/
theorem auditSelected_iff (s : Nat) : auditSelected s = true ↔ s ≤ selectionThreshold := by
  simp only [auditSelected, evaluate, auditProbabilityParts_eq, perbillOne, u64Max,
    selectionThreshold, decide_eq_true_eq]
  omega

/-- **Headline 1a.** Exactly `4611686036874131978` of the `2^64` samples select. -/
theorem selection_count_exact : countBelow auditSelected u64Space = selectingSamples := by
  have h : ∀ i, i < u64Space → auditSelected i = decide (i ≤ selectionThreshold) := by
    intro i _
    rw [Bool.eq_iff_iff, auditSelected_iff]
    simp
  rw [countBelow_congr u64Space h, countBelow_le_threshold]
  decide

/-- **Headline 1b.** Exact distance from 25%: `4 * count = 2^64 + 73786976296`.
Under a uniform 64-bit sample the selection probability is
`1/4 + 18446744074 / 2^64`, i.e. 25% plus about `1.0e-9` (one extra Perbill
bucket from the non-strict `<=`, plus the floor). The bias is upward: slightly
MORE audits than priced. -/
theorem selection_bias_exact : 4 * selectingSamples = u64Space + 73786976296 := by decide

/-- The rate lies strictly between `0.250000001` and `0.250000002`. -/
theorem selection_rate_bounds :
    250000001 * u64Space < 1000000000 * selectingSamples ∧
    1000000000 * selectingSamples < 250000002 * u64Space := by decide

/-- The true rate is at least the basis-point rate task-registry prices
collateral with, so pricing at 2500 bps never over-states detection through
this arithmetic. -/
theorem selection_rate_ge_priced :
    auditProbabilityBps * u64Space ≤ bpsDenom * selectingSamples := by decide

/-- Sanity: the threshold itself, both sides of the boundary. -/
example : auditSelected selectionThreshold = true ∧
    auditSelected (selectionThreshold + 1) = false := by decide

/-- Instantiation at runtime constants: the count is exactly the number of
samples `< 2^64` whose Perbill score is at most `Perbill::from_percent(25)`. -/
example : countBelow (fun s => decide (perbillOne * s / u64Max ≤ perbillFromPercent 25))
    u64Space = 4611686036874131978 := selection_count_exact

/-! ## §2 Grinding

### Order of events (code citations)

* The worker's VRF proof is verified at admission against a context hash of
  the INCLUDING block's parent hash and number (`lib.rs:1759-1786`,
  `verification.rs:157-170`, `vrf.rs:63-80`). The VRF key is write-once
  (`lib.rs:1968-1973`). One commitment per `(worker, task, epoch, shard)`
  (`lib.rs:1672-1680`). So the worker-side input to selection is fixed in
  block `b`.
* Selection resolves in `on_initialize` of block `b + max(delay,1)`
  (`lib.rs:1618-1623, 1834-1835`); `AuditEntropyDelayBlocks = 5`
  (runtime `lib.rs:886`).
* `audit_entropy()` (`lib.rs:3570-3593`) folds the hashes of blocks
  `resolve_at-1, -2, -3`.
-/

/-- `AuditEntropyDelayBlocks = ConstU32<5>` (runtime `lib.rs:886`). -/
def auditEntropyDelayBlocks : Nat := 5

/-- Heights whose hashes `audit_entropy` folds when called at `resolveAt`
(`lib.rs:3571-3589`: three steps of `height.saturating_sub(1)`). -/
def entropyHeights (resolveAt : Nat) : List Nat :=
  [resolveAt - 1, resolveAt - 2, resolveAt - 3]

/-- With the runtime delay every folded block is strictly later than the
block that included the commitment. -/
theorem entropy_strictly_after_submission (b : Nat) :
    ∀ h ∈ entropyHeights (b + auditEntropyDelayBlocks), b < h := by
  simp [entropyHeights, auditEntropyDelayBlocks]

/-- That ordering needs `delay ≥ 4`: at `delay = 3` the oldest folded hash is
the including block itself. (Model-level remark about the constant; the
runtime value is 5.) -/
theorem entropy_ordering_needs_delay_four (b : Nat) :
    b ∈ entropyHeights (b + 3) := by
  simp [entropyHeights]

/-- **Headline 2 (no grinding under ideal entropy).** Two-stage game.
Stage 1: the worker fixes `w : W` (key, commitment contents, block of
submission, …). Stage 2: entropy `e < N` is drawn.
The score is `mix w e`.

Hypotheses, all explicit:
* `hmix`/`hinv` (BALANCED MIXING): for every worker choice `w`, `e ↦ mix w e`
  is a bijection of `[0,N)`. This is the idealisation of blake2-256 with a
  worker-chosen prefix as a random permutation of the entropy; Lean does not
  prove it.
* UNIFORM, INDEPENDENT ENTROPY is the counting itself: every `e < N` is one
  outcome, and the outcome space does not depend on `w`.

Conclusion: the number of entropy outcomes that select is the same for every
worker strategy, and equals the number of selecting scores. -/
theorem no_grinding_uniform_entropy {W : Type} (N : Nat) (sel : Nat → Bool)
    (mix inv : W → Nat → Nat)
    (hmix : ∀ w e, e < N → mix w e < N ∧ inv w (mix w e) = e)
    (hinv : ∀ w x, x < N → inv w x < N ∧ mix w (inv w x) = x) (w : W) :
    countBelow (fun e => sel (mix w e)) N = countBelow sel N :=
  countBelow_perm sel N (mix w) (inv w) (hmix w) (hinv w)

/-- Any two worker strategies are selected on the same number of outcomes. -/
theorem no_strategy_beats_another {W : Type} (N : Nat) (sel : Nat → Bool)
    (mix inv : W → Nat → Nat)
    (hmix : ∀ w e, e < N → mix w e < N ∧ inv w (mix w e) = e)
    (hinv : ∀ w x, x < N → inv w x < N ∧ mix w (inv w x) = x) (w₁ w₂ : W) :
    countBelow (fun e => sel (mix w₁ e)) N = countBelow (fun e => sel (mix w₂ e)) N := by
  rw [no_grinding_uniform_entropy N sel mix inv hmix hinv w₁,
    no_grinding_uniform_entropy N sel mix inv hmix hinv w₂]

/-- Instantiation at runtime constants, with a concrete balanced mixer
(`mix w e = (w + e) mod 2^64`) showing the hypotheses are satisfiable: every
worker offset `w` is selected on exactly `selectingSamples` of `2^64` outcomes. -/
example (w : Nat) :
    countBelow (fun e => auditSelected ((w + e) % u64Space)) u64Space = selectingSamples := by
  rw [no_grinding_uniform_entropy u64Space auditSelected
    (fun w e => (w + e) % u64Space)
    (fun w x => (x + (u64Space - w % u64Space)) % u64Space)
    (by intro w e he; simp only [u64Space] at he ⊢; omega)
    (by intro w x hx; simp only [u64Space] at hx ⊢; omega) w]
  exact selection_count_exact

/-! ### What survives the two-stage argument

The theorem above needs the entropy to be drawn AFTER and INDEPENDENTLY of
every adversarial choice. `audit_entropy` is a fold of block hashes, and the
author of block `resolve_at - 1` chooses its own block contents after seeing
the two earlier hashes (ADR 0053, "Problem"). That author is a last mover.

**Break (model-level; the mechanism is recorded in `docs/adr/0053`, code at
`lib.rs:3570-3593`).** Model: the last author can build `k` candidate blocks;
idealise each candidate's score as an independent uniform value (named
assumption `IID-CANDIDATES`: blake2 as a random function of the block hash).
An outcome is the `k`-tuple of candidate scores. The author publishes a
non-selecting candidate whenever one exists, so the colluding worker is
selected only on tuples where ALL `k` candidates select.
-/

/-- **Break 2a.** With `k` grindable candidates, the colluding worker is
selected on exactly `S^k` of the `N^k` outcomes (`S` = selecting scores). -/
theorem grind_selected_count (N : Nat) (sel : Nat → Bool) (k : Nat) :
    countTuples N k (fun t => t.all sel) = countBelow sel N ^ k ∧
    countTuples N k (fun _ => true) = N ^ k :=
  ⟨countTuples_all N sel k, countTuples_true N k⟩

/-- Runtime instance: `selectingSamples^k` of `(2^64)^k`. -/
theorem grind_selected_count_runtime (k : Nat) :
    countTuples u64Space k (fun t => t.all auditSelected) = selectingSamples ^ k := by
  rw [countTuples_all, selection_count_exact]

/-- Instantiation of Break 2a at runtime constants with `k = 2`. -/
example : countTuples u64Space 2 (fun t => t.all auditSelected) = selectingSamples ^ 2 ∧
    countTuples u64Space 2 (fun _ => true) = u64Space ^ 2 := by
  have h := grind_selected_count u64Space auditSelected 2
  rw [selection_count_exact] at h
  exact h

/-- One bit of grinding (two candidate blocks): selected on fewer than 1 in 15
outcomes (and more than 1 in 17), down from 1 in 4. -/
theorem grind_two_candidates :
    15 * selectingSamples ^ 2 < u64Space ^ 2 ∧ u64Space ^ 2 < 17 * selectingSamples ^ 2 := by
  decide

/-- Sixteen candidates (the figure ADR 0053 quotes): selected on fewer than
1 in 4 billion outcomes. -/
theorem grind_sixteen_candidates :
    4000000000 * selectingSamples ^ 16 < u64Space ^ 16 := by decide

/-- **Break 2b (assumption-free).** Whatever the selection table `cand h j`
(honest randomness `h`, adversary's candidate index `j < k`), a last mover
with at least one candidate is never selected MORE often than a party with
no choice. No independence or uniformity hypothesis. -/
theorem last_mover_never_worse (H k : Nat) (hk : 0 < k) (sel : Nat → Bool)
    (cand : Nat → Nat → Nat) :
    countBelow (fun h => allBelow (fun j => sel (cand h j)) k) H
      ≤ countBelow (fun h => sel (cand h 0)) H :=
  countBelow_mono H (fun _ _ hall => allBelow_spec _ k hall 0 hk)

/-- Instantiation at runtime constants: two candidate scores `h` and `h+1`
(mod `2^64`) for each honest value `h`. -/
example :
    countBelow (fun h => allBelow (fun j => auditSelected ((h + j) % u64Space)) 2) u64Space
      ≤ countBelow (fun h => auditSelected ((h + 0) % u64Space)) u64Space :=
  last_mover_never_worse u64Space 2 (by decide) auditSelected (fun h j => (h + j) % u64Space)

/-- **Sybil identities do not change the per-commitment rate** (named
assumption `IID-IDENTITIES`: the `n+1` identities' scores are independent
uniform values; each identity has its own write-once VRF key,
`lib.rs:1968-1973`, and its own bond and assignment, `lib.rs:1692-1719`).
Among all `(n+1)`-tuples of scores, identity 0 is selected on `S * N^n`,
the same fraction `S/N` as a single identity. -/
theorem sybil_marginal_count (N : Nat) (sel : Nat → Bool) (n : Nat) :
    countTuples N (n + 1) (fun t => sel (t.headD 0)) = countBelow sel N * N ^ n :=
  countTuples_head N sel n

/-- Instantiation at runtime constants. -/
example (n : Nat) : countTuples u64Space (n + 1) (fun t => auditSelected (t.headD 0))
    = selectingSamples * u64Space ^ n := by
  rw [sybil_marginal_count, selection_count_exact]

/-- All `n` identities escape on `(N - S)^n`-many outcomes: the count of
tuples with no selected entry. -/
theorem sybil_all_escape_count (N : Nat) (sel : Nat → Bool) (n : Nat) :
    countTuples N n (fun t => t.all (fun x => !sel x))
      = countBelow (fun x => !sel x) N ^ n :=
  countTuples_all N (fun x => !sel x) n

/-! ### Post-entropy options the code leaves the worker

Transcription of how each terminal audit exit treats the per-commitment
collateral `K` and the epoch reward. -/

/-- Terminal exits of one commitment's audit lifecycle. -/
inductive AuditExit
  /-- Score above 25%: `lib.rs:3787-3797`. -/
  | notSelected
  /-- Final PASS: `finalize_audit`, `lib.rs:3409-3445`. -/
  | finalPass
  /-- Final FAIL: `finalize_audit`, `lib.rs:3409-3445`. -/
  | finalFail
  /-- Worker never committed a reveal digest: `lib.rs:2713-2715, 2794-2818`. -/
  | missingReveal
  /-- Digest present, no side reached quorum: `lib.rs:2716-2722, 2778-2794`. -/
  | inconclusiveWithDigest
  /-- Selected but the per-task audit queue was full: `lib.rs:3742-3759, 4248-4286`. -/
  | droppedNoSlot
  /-- No committee could be drawn before the timeout: `lib.rs:3138-3161`. -/
  | committeeTimeout
  deriving DecidableEq, Repr

/-- Is the commitment collateral forfeited (`settle_commitment_collateral(key, forfeit)`)?
`lib.rs:3434` (`!passed`), `2794` (`reveal_missing`), `3151` (`false`),
`3788-3796` (`false`, also reached by a dropped audit because `pending` is false). -/
def AuditExit.forfeits : AuditExit → Bool
  | .finalFail | .missingReveal => true
  | _ => false

/-- Does the contribution stay payable? `on_audit_inconclusive` withholds it
(`lib.rs:2793, 3150, 3754`); a final FAIL withholds through `on_audit_resolved`
(`lib.rs:3432`). -/
def AuditExit.paid : AuditExit → Bool
  | .notSelected | .finalPass => true
  | _ => false

/-- Withholding the reveal DIGEST (never calling `commit_audit_reveal`) after
seeing the beacon is priced like a FAIL (closed in spec 52:
`lib.rs:2794-2810`). This says nothing about committing a digest and then
withholding the envelope it names: that is `inconclusiveWithDigest`, see
`data_withholding_beats_honest_work`. -/
theorem silence_not_cheaper_than_fail :
    AuditExit.forfeits .missingReveal = AuditExit.forfeits .finalFail ∧
    AuditExit.paid .missingReveal = AuditExit.paid .finalFail := by decide

/-- The exits that are neither paid nor penalised: exactly three. These are
the "zero-penalty" exits used in §5. -/
theorem zero_penalty_exits (x : AuditExit) :
    (x.forfeits = false ∧ x.paid = false) ↔
      (x = .inconclusiveWithDigest ∨ x = .droppedNoSlot ∨ x = .committeeTimeout) := by
  cases x <;> decide

example : AuditExit.forfeits .inconclusiveWithDigest = false ∧
    AuditExit.paid .inconclusiveWithDigest = false :=
  (zero_penalty_exits .inconclusiveWithDigest).2 (Or.inl rfl)

/-- Expected payoff, multiplied by `bpsDenom`, of a worker who spends nothing
on training, is paid `R` when not selected (probability `1 - P`), and when
selected leaves through exit `x` with collateral `K` at stake. -/
def fabricatorPayoffX (x : AuditExit) (K R : Nat) : Int :=
  ((bpsDenom - auditProbabilityBps : Nat) : Int) * R
    + (auditProbabilityBps : Int) * (if x.paid then (R : Int) else 0)
    - (auditProbabilityBps : Int) * (if x.forfeits then (K : Int) else 0)

/-- Expected payoff, multiplied by `bpsDenom`, of honest work costing `C`:
always paid (not selected, or selected and PASS). -/
def honestPayoffX (R C : Nat) : Int := (bpsDenom : Int) * ((R : Int) - (C : Int))

/-- **Break 2c (digest without data; no Byzantine verifier needed).**
`commit_audit_reveal` accepts any non-zero 32 bytes from the audited worker
(`lib.rs:3189-3194, 3233`); the envelope itself lives off chain. If the
worker never publishes it, honest verifiers ABSTAIN
(`fl/flchain_fl/audit_committee.py:1414-1419, 935-946`;
`docs/THREAT_MODEL.md:327-333`: "no signed availability receipt … Verifiers
abstain rather than slash on that ambiguity"), no side reaches quorum, and
the audit ends `inconclusiveWithDigest`: `K` is released and nobody is
slashed (`lib.rs:2709-2722, 2794`).

So for EVERY collateral `K`, a selected fabricator who takes this exit loses
nothing, and its expected payoff `(1-P)·R` is independent of `K`. It beats
honest work whenever `C > P·R` (`auditProbabilityBps·R < bpsDenom·C`).
The collateral inequality prices only the exits `finalFail` and
`missingReveal`. -/
theorem data_withholding_beats_honest_work (K R C : Nat)
    (h : auditProbabilityBps * R < bpsDenom * C) :
    fabricatorPayoffX .inconclusiveWithDigest K R
        = ((bpsDenom - auditProbabilityBps : Nat) : Int) * R ∧
    honestPayoffX R C < fabricatorPayoffX .inconclusiveWithDigest K R := by
  simp only [fabricatorPayoffX, honestPayoffX, AuditExit.paid, AuditExit.forfeits,
    auditProbabilityBps, bpsDenom] at h ⊢
  simp only [Bool.false_eq_true, ite_false]
  omega

/-- Runtime instance: `R = 100`, declared cost `C = 125`, collateral `K = 1500`
(or any other `K`). Honest work nets `-25` per commitment, the withholding
fabricator nets `+75`. -/
example : honestPayoffX 100 125 < fabricatorPayoffX .inconclusiveWithDigest 1500 100 :=
  (data_withholding_beats_honest_work 1500 100 125 (by decide)).2

/-- Contrast: the exit the collateral DOES price. With `K = 900`, `R = 100` a
fabricator that ends in `finalFail` when selected has negative expectation. -/
example : fabricatorPayoffX .finalFail 900 100 < 0 := by decide

/-! ## §3 Committee capture

`draw_audit_committee` (`lib.rs:4007-4156`): candidates are the bonded
`VerifierList` minus the audited worker, filtered to verifiers that declared
the audit policy's runtime fingerprint (`lib.rs:4072-4082`). If at least
`MinAuditCommitteeSize` candidates exist, `MaxAuditCommittee` of them are drawn
WITHOUT replacement (`candidates.remove(pick)`, `lib.rs:4093-4112`).

Model: the pool has `V` eligible candidates of which `a` are Byzantine
(colluding with the audited worker), and every `c`-subset is one outcome
(named assumption `UNIFORM-COMMITTEE`; see the modelling gaps for the
`u32 % len` pick bias and the shared beacon).
-/

/-- Binomial coefficient by Pascal's rule (core Lean has no `Nat.choose`). -/
def choose : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => choose n k + choose n (k + 1)

theorem choose_zero_right (n : Nat) : choose n 0 = 1 := by cases n <;> rfl

theorem choose_eq_zero_of_lt : ∀ n k, n < k → choose n k = 0
  | _, 0, h => absurd h (Nat.not_lt_zero _)
  | 0, _ + 1, _ => rfl
  | n + 1, k + 1, h => by
    simp only [choose]
    rw [choose_eq_zero_of_lt n k (by omega), choose_eq_zero_of_lt n (k + 1) (by omega)]

theorem choose_pos : ∀ n k, k ≤ n → 0 < choose n k
  | n, 0, _ => by rw [choose_zero_right]; exact Nat.one_pos
  | 0, k + 1, h => absurd h (by omega)
  | n + 1, k + 1, h => by
    simp only [choose]
    have := choose_pos n k (by omega)
    omega

theorem choose_one_right : ∀ n, choose n 1 = n
  | 0 => rfl
  | n + 1 => by
    show choose n 0 + choose n 1 = n + 1
    rw [choose_zero_right, choose_one_right n]
    omega

private theorem succ_mul_choose_step (n k a b B : Nat)
    (h1 : (n + 1) * a = (a + b) * (k + 1)) (h2 : (n + 1) * b = B * (k + 2)) :
    (n + 2) * (a + b) = (a + b + B) * (k + 2) := by grind

/-- `(n+1) * C(n,k) = C(n+1,k+1) * (k+1)`. -/
theorem succ_mul_choose : ∀ n k, (n + 1) * choose n k = choose (n + 1) (k + 1) * (k + 1)
  | 0, 0 => by decide
  | 0, k + 1 => by simp [choose]
  | n + 1, 0 => by
    rw [choose_zero_right, choose_one_right]
  | n + 1, k + 1 =>
    succ_mul_choose_step n k (choose n k) (choose n (k + 1))
      (choose (n + 1) (k + 2)) (succ_mul_choose n k) (succ_mul_choose n (k + 1))

/-- Multiplicative evaluator, linear recursion, used only so the kernel can
evaluate large binomials. Proven equal to `choose` below. -/
def chooseFast : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => (n + 1) * chooseFast n k / (k + 1)

theorem choose_eq_chooseFast : ∀ n k, choose n k = chooseFast n k
  | n, 0 => by rw [choose_zero_right]; cases n <;> rfl
  | 0, _ + 1 => rfl
  | n + 1, k + 1 => by
    show choose (n + 1) (k + 1) = (n + 1) * chooseFast n k / (k + 1)
    rw [← choose_eq_chooseFast n k, succ_mul_choose, Nat.mul_div_cancel _ (Nat.succ_pos k)]

/-- Committees of size `c` with EXACTLY `j` Byzantine members, from a pool of
`V` containing `a` Byzantine: `C(a,j) * C(V-a, c-j)`. -/
def exactlyByz (V a c j : Nat) : Nat := choose a j * choose (V - a) (c - j)

/-- Committees with AT LEAST `q` Byzantine members (hypergeometric numerator):
`Σ_{j=q}^{c} C(a,j) * C(V-a, c-j)`. -/
def atLeastByz (V a c q : Nat) : Nat :=
  sumBelow (fun i => exactlyByz V a c (q + i)) (c + 1 - q)

/-- Same sum through the fast evaluator. -/
def atLeastByzFast (V a c q : Nat) : Nat :=
  sumBelow (fun i => chooseFast a (q + i) * chooseFast (V - a) (c - (q + i))) (c + 1 - q)

theorem atLeastByz_eq_fast (V a c q : Nat) : atLeastByz V a c q = atLeastByzFast V a c q := by
  simp only [atLeastByz, atLeastByzFast, exactlyByz, choose_eq_chooseFast]

/-- **Headline 3a.** Fewer than `q` Byzantine verifiers in the whole pool:
no committee has `q` of them. -/
theorem capture_impossible_below_quorum (V a c q : Nat) (h : a < q) :
    atLeastByz V a c q = 0 :=
  sumBelow_eq_zero _ (fun i _ => by
    simp [exactlyByz, choose_eq_zero_of_lt a (q + i) (by omega)])

/-- **Break 3b.** As soon as the pool holds `q` Byzantine verifiers (and
enough honest ones to fill the remaining seats) some committee has `q`. -/
theorem capture_possible_at_quorum (V a c q : Nat) (hq : q ≤ a) (hc : q ≤ c)
    (hh : c - q ≤ V - a) : 0 < atLeastByz V a c q := by
  have h0 : 0 < exactlyByz V a c (q + 0) :=
    Nat.mul_pos (choose_pos a q hq) (choose_pos (V - a) (c - q) hh)
  exact Nat.lt_of_lt_of_le h0
    (term_le_sumBelow (fun i => exactlyByz V a c (q + i)) (c + 1 - q) 0 (by omega))

/-! ### Validation of the formula by exhaustive enumeration (small pool)

A committee is a bitmask `m < 2^V`; verifier `i` sits iff bit `i` is set;
the Byzantine verifiers are `i < a`. -/

/-- Number of set bits among the lowest `fuel` bits of `m`. -/
def bitCount : Nat → Nat → Nat
  | 0, _ => 0
  | fuel + 1, m => m % 2 + bitCount fuel (m / 2)

/-- Brute-force count of `c`-subsets of a `V`-pool with at least `q` of the
first `a` members. -/
def bruteAtLeast (V a c q : Nat) : Nat :=
  countBelow (fun m => bitCount V m == c && decide (q ≤ bitCount a m)) (2 ^ V)

set_option maxRecDepth 100000 in
/-- The hypergeometric sum agrees with exhaustive enumeration of all 1024
subsets of a 10-verifier pool with 5 Byzantine, at the runtime committee
size 7, for the capture threshold 5, the blocking threshold 3, and the total. -/
example : bruteAtLeast 10 5 7 5 = atLeastByz 10 5 7 5 ∧
    bruteAtLeast 10 5 7 3 = atLeastByz 10 5 7 3 ∧
    bruteAtLeast 10 5 7 0 = choose 10 7 := by decide

/-! ### Runtime committee parameters -/

/-- `MaxAuditCommittee = ConstU32<7>` (runtime `lib.rs:895`): the draw target
(`lib.rs:4058`). -/
def auditCommitteeSize : Nat := 7

/-- Size of the committee `draw_audit_committee` samples from `candidates`
eligible verifiers (`lib.rs:4085-4112`); `0` = no sampled committee (bootstrap
delegate fallback or `AuditCommitteeUnavailable`, `lib.rs:4113-4140`). -/
def drawnCommitteeSize (candidates : Nat) : Nat :=
  if minAuditCommitteeSize ≤ candidates then min auditCommitteeSize candidates else 0

/-- Because min = max = 7, every sampled committee has exactly 7 members. -/
theorem drawnCommitteeSize_eq (candidates : Nat) (h : minAuditCommitteeSize ≤ candidates) :
    drawnCommitteeSize candidates = 7 := by
  have h' : 7 ≤ candidates := h
  simp [drawnCommitteeSize, minAuditCommitteeSize, auditCommitteeSize, h']

/-- `members.saturating_mul(2).div_ceil(3).max(1)` — the vote threshold of
`close_audit_vote` (`lib.rs:2689-2690`) and `close_audit_challenge`
(`lib.rs:2516-2517`). `div_ceil` rounds UP. -/
def quorum (members : Nat) : Nat := max ((2 * members + 2) / 3) 1

/-- Smallest number of non-cooperating members that leaves the rest below
quorum. -/
def blockingSize (members : Nat) : Nat := members - quorum members + 1

theorem quorum_seven : quorum auditCommitteeSize = 5 := by decide
theorem blockingSize_seven : blockingSize auditCommitteeSize = 3 := by decide

/-- `MaxVerifiers = ConstU32<64>` (runtime `lib.rs:626`): the pool cannot
exceed 64, so `V = 64` is the largest reachable case. -/
def maxVerifiers : Nat := 64

/-- Committees (size 7) in which Byzantine members alone reach the verdict
quorum of 5. -/
def captureCount (V a : Nat) : Nat := atLeastByz V a auditCommitteeSize (quorum auditCommitteeSize)

/-- Committees (size 7) in which Byzantine members can deny the honest side
its quorum (at least 3 Byzantine, so at most 4 honest). -/
def blockCount (V a : Nat) : Nat :=
  atLeastByz V a auditCommitteeSize (blockingSize auditCommitteeSize)

/-- All committees. -/
def totalCommittees (V : Nat) : Nat := choose V auditCommitteeSize

/-- Fewer than 5 Byzantine verifiers can never own a verdict. -/
theorem captureCount_zero (V a : Nat) (h : a < 5) : captureCount V a = 0 :=
  capture_impossible_below_quorum V a _ _ (by rw [quorum_seven]; exact h)

/-- Instantiation at the pool cap: 4 Byzantine of 64 capture nothing. -/
example : captureCount maxVerifiers 4 = 0 := captureCount_zero _ 4 (by decide)

/-- Fewer than 3 Byzantine verifiers can never block one. -/
theorem blockCount_zero (V a : Nat) (h : a < 3) : blockCount V a = 0 :=
  capture_impossible_below_quorum V a _ _ (by rw [blockingSize_seven]; exact h)

/-- Instantiation: 5 Byzantine verifiers in a pool of at least 7 suffice. -/
example (V : Nat) (hV : 7 ≤ V) : 0 < captureCount V 5 :=
  capture_possible_at_quorum V 5 _ _ (by decide) (by decide)
    (by rw [quorum_seven]; simp only [auditCommitteeSize]; omega)

/-- Instantiation: 3 Byzantine verifiers in a pool of at least 7 can block. -/
example (V : Nat) (hV : 7 ≤ V) : 0 < blockCount V 3 :=
  capture_possible_at_quorum V 3 _ _ (by decide) (by decide)
    (by rw [blockingSize_seven]; simp only [auditCommitteeSize]; omega)

/-- Exact counts, committee size 7, verdict quorum 5, blocking size 3.
Each row: `(V, a, total, capture, block)`. -/
def captureTable : List (Nat × Nat × Nat × Nat × Nat) :=
  [ (21,  7,    116280,      2010,     49785),
    (21, 10,    116280,     16290,     90540),
    (30, 10,   2035800,     52200,    873000),
    (30, 15,   2035800,    396825,   1638975),
    (64, 21, 621216192,  20824779, 258820964),
    (64, 32, 621216192, 132246496, 488969696) ]

/-- **Headline 3c.** Every row of `captureTable` is exact, and each total
equals the sum over all Byzantine counts (Vandermonde consistency). -/
theorem captureTable_exact :
    ∀ row ∈ captureTable,
      totalCommittees row.1 = row.2.2.1 ∧
      captureCount row.1 row.2.1 = row.2.2.2.1 ∧
      blockCount row.1 row.2.1 = row.2.2.2.2 ∧
      atLeastByz row.1 row.2.1 auditCommitteeSize 0 = row.2.2.1 := by
  simp only [captureTable, totalCommittees, captureCount, blockCount, atLeastByz_eq_fast,
    choose_eq_chooseFast]
  decide

/-- One third Byzantine, pool 21: capture fraction is `2010/116280` (between
1.7% and 1.8%); blocking fraction is `49785/116280` (between 42% and 43%). -/
theorem third_byzantine_pool21 :
    17 * totalCommittees 21 < 1000 * captureCount 21 7 ∧
    1000 * captureCount 21 7 < 18 * totalCommittees 21 ∧
    42 * totalCommittees 21 < 100 * blockCount 21 7 ∧
    100 * blockCount 21 7 < 43 * totalCommittees 21 := by
  simp only [totalCommittees, captureCount, blockCount, atLeastByz_eq_fast,
    choose_eq_chooseFast]
  decide

/-- One third Byzantine at the pool cap 64: capture between 3.3% and 3.4%,
blocking between 41% and 42%. -/
theorem third_byzantine_pool64 :
    33 * totalCommittees 64 < 1000 * captureCount 64 21 ∧
    1000 * captureCount 64 21 < 34 * totalCommittees 64 ∧
    41 * totalCommittees 64 < 100 * blockCount 64 21 ∧
    100 * blockCount 64 21 < 42 * totalCommittees 64 := by
  simp only [totalCommittees, captureCount, blockCount, atLeastByz_eq_fast,
    choose_eq_chooseFast]
  decide

/-! ## §4 The tally and the challenge

### Tally (`close_audit_vote`, `lib.rs:2689-2722`)

`threshold = ceil(2*members/3).max(1)`; PASS if `pass_votes >= threshold`,
else FAIL if `fail_votes >= threshold`, else `None`; and `None` regardless if
the worker never committed a reveal digest. Only REVEALED votes are counted.
-/

/-- `close_audit_vote` verdict (`lib.rs:2713-2722`); identical rule in
`close_audit_challenge` (`lib.rs:2523-2531`). PASS is tested first.
`none` = INCONCLUSIVE. -/
def tally (members pass fail : Nat) (digestPresent : Bool) : Option Bool :=
  if digestPresent = false then none
  else if quorum members ≤ pass then some true
  else if quorum members ≤ fail then some false
  else none

theorem quorum_pos (c : Nat) : 0 < quorum c :=
  Nat.lt_of_lt_of_le Nat.one_pos (Nat.le_max_right _ _)

theorem tally_eq_some_true (c p f : Nat) : tally c p f true = some true ↔ quorum c ≤ p := by
  unfold tally
  by_cases hp : quorum c ≤ p <;> by_cases hf : quorum c ≤ f <;> simp [hp, hf]

theorem tally_eq_some_false (c p f : Nat) :
    tally c p f true = some false ↔ ¬ quorum c ≤ p ∧ quorum c ≤ f := by
  unfold tally
  by_cases hp : quorum c ≤ p <;> by_cases hf : quorum c ≤ f <;> simp [hp, hf]

theorem tally_eq_none (c p f : Nat) :
    tally c p f true = none ↔ ¬ quorum c ≤ p ∧ ¬ quorum c ≤ f := by
  unfold tally
  by_cases hp : quorum c ≤ p <;> by_cases hf : quorum c ≤ f <;> simp [hp, hf]

/-- PASS votes when `r` honest members reveal the true verdict `truth` and
Byzantine members reveal `x` PASS votes. Honest members that are offline or
cannot fetch the evidence abstain and are simply not in `r`. -/
def passVotes (truth : Bool) (r x : Nat) : Nat := (if truth then r else 0) + x

/-- FAIL votes: `r` honest reveals of the truth plus `y` Byzantine FAIL votes. -/
def failVotes (truth : Bool) (r y : Nat) : Nat := (if truth then 0 else r) + y

/-- **Headline 4a (safety of one vote).** If fewer than `quorum` members are
Byzantine, no vote pattern produces the WRONG determinate verdict, however
many honest members abstain.
Assumption `HONEST-NEVER-LIES`: an honest member either reveals the true
verdict or abstains (correct re-execution, correct ε, same evidence). -/
theorem no_wrong_verdict_below_quorum (c b r x y : Nat) (truth digest : Bool)
    (hb : b < quorum c) (hxy : x + y ≤ b) :
    tally c (passVotes truth r x) (failVotes truth r y) digest ≠ some (!truth) := by
  cases digest
  · simp [tally]
  · cases truth
    · show tally c (passVotes false r x) (failVotes false r y) true ≠ some true
      rw [Ne, tally_eq_some_true]
      simp only [passVotes, Bool.false_eq_true, ite_false]
      omega
    · show tally c (passVotes true r x) (failVotes true r y) true ≠ some false
      rw [Ne, tally_eq_some_false]
      simp only [failVotes, ite_true]
      omega

/-- Instantiation at the runtime committee: 4 Byzantine of 7 voting PASS on a
fabricated commitment cannot make it PASS. -/
example : tally 7 (passVotes false 3 4) (failVotes false 3 0) true ≠ some (!false) :=
  no_wrong_verdict_below_quorum 7 4 3 4 0 false true (by decide) (by decide)

/-- **Headline 4b (liveness of one vote).** If at least `quorum` honest
members REVEAL and fewer than `quorum` are Byzantine, the verdict is the truth.
`hr` is the named assumption `EVIDENCE-AVAILABLE`: `r` counts honest members
who could fetch the worker's off-chain reveal envelope, re-execute it and
reveal a vote in time. The audited worker controls that envelope's
availability (`data_withholding_beats_honest_work`), so for a FAIL verdict on
a fabricated commitment `hr` is in the adversary's hands. -/
theorem honest_quorum_decides (c b r x y : Nat) (truth : Bool)
    (hr : quorum c ≤ r) (hb : b < quorum c) (hxy : x + y ≤ b) :
    tally c (passVotes truth r x) (failVotes truth r y) true = some truth := by
  cases truth
  · rw [tally_eq_some_false]
    simp only [passVotes, failVotes, Bool.false_eq_true, ite_false]
    omega
  · rw [tally_eq_some_true]
    simp only [passVotes, ite_true]
    omega

/-- Instantiation at the runtime committee: 5 honest reveals, 2 Byzantine. -/
example : tally 7 (passVotes false 5 2) (failVotes false 5 0) true = some false :=
  honest_quorum_decides 7 2 5 2 0 false (by decide) (by decide) (by decide)

/-- **Break 4c (blocking).** If fewer than `quorum` members are honest, the
Byzantine members abstaining makes the audit INCONCLUSIVE although every
honest member revealed the truth. Abstaining is free: only a commit that is
never revealed is slashed (`lib.rs:2678-2687`). -/
theorem minority_blocks_verdict (c h : Nat) (truth : Bool) (hh : h < quorum c) :
    tally c (passVotes truth h 0) (failVotes truth h 0) true = none := by
  have hq := quorum_pos c
  rw [tally_eq_none]
  cases truth <;> simp only [passVotes, failVotes, Bool.false_eq_true, ite_false, ite_true] <;>
    omega

/-- Runtime instance: 3 of 7. Four honest FAIL votes on a fabricated
commitment do not reach the quorum of 5 when the 3 colluders abstain … -/
example : tally 7 (passVotes false 4 0) (failVotes false 4 0) true = none :=
  minority_blocks_verdict 7 4 false (by decide)

/-- … nor when they vote PASS. -/
example : tally 7 (passVotes false 4 3) (failVotes false 4 0) true = none := by decide

/-- The same theorem with ZERO honest reveals: the outcome when the worker
withholds the envelope and every honest member abstains (Break 2c). -/
example : tally 7 (passVotes false 0 0) (failVotes false 0 0) true = none :=
  minority_blocks_verdict 7 0 false (by decide)

/-- **Break 4d (capture).** With `quorum` Byzantine members (so fewer than
`quorum` honest ones) voting the lie, the verdict is the lie: a fabricated
commitment PASSES, an honest one FAILS. -/
theorem capture_flips_verdict (c h b : Nat) (truth : Bool)
    (hb : quorum c ≤ b) (hh : h < quorum c) :
    tally c (passVotes truth h (if truth then 0 else b))
      (failVotes truth h (if truth then b else 0)) true = some (!truth) := by
  cases truth
  · show tally c (passVotes false h (if false = true then 0 else b))
      (failVotes false h (if false = true then b else 0)) true = some true
    rw [tally_eq_some_true]
    simp only [passVotes, Bool.false_eq_true, ite_false]
    omega
  · show tally c (passVotes true h (if true = true then 0 else b))
      (failVotes true h (if true = true then b else 0)) true = some false
    rw [tally_eq_some_false]
    simp only [passVotes, failVotes, ite_true]
    omega

/-- Runtime instance: 5 of 7 pass a fabricated commitment … -/
example : tally 7 (passVotes false 2 (if false = true then 0 else 5))
    (failVotes false 2 (if false = true then 5 else 0)) true = some (!false) :=
  capture_flips_verdict 7 2 5 false (by decide) (by decide)

/-- … and fail an honest one. -/
example : tally 7 (passVotes true 2 (if true = true then 0 else 5))
    (failVotes true 2 (if true = true then 5 else 0)) true = some (!true) :=
  capture_flips_verdict 7 2 5 true (by decide) (by decide)

/-- The worker's own lever: no reveal digest, no determinate verdict
(`lib.rs:2713-2715`). Priced as `AuditExit.missingReveal`. -/
theorem missing_digest_is_inconclusive (c p f : Nat) : tally c p f false = none := rfl

/-! ### Challenge (`challenge_audit_verdict`, `lib.rs:2387-2465`;
`close_audit_challenge`, `lib.rs:2481-2651`; `prune_settled_audit_votes`,
`lib.rs:2915-2955`)

`challenge_audit_verdict` performs NO on-chain re-verification. It draws a
second, larger committee and that committee VOTES under the same tally rule.
What the code requires of a challenge:

* a determinate provisional verdict exists (`SettledAuditVotes`, written only
  for `Some(_)`: `lib.rs:2403-2404, 2730-2745`) — an INCONCLUSIVE base vote
  cannot be challenged;
* the challenger is a bonded verifier, not unbonding, and not the audited
  worker (`lib.rs:2395-2415`);
* the block is before `window_end` = settle block + `ChallengeWindowBlocks`
  (`lib.rs:2405-2408, 2741-2742`);
* at most `MaxChallengeAttempts` opened attempts (`lib.rs:2417-2422`);
* a challenge committee of the target size can be drawn from the pool minus
  worker, challenger and the WHOLE base committee (`lib.rs:3932-3972`).
-/

/-- `MaxChallengeCommittee = ConstU32<14>` (runtime `lib.rs:899`). -/
def maxChallengeCommittee : Nat := 14

/-- `ChallengeCommitteeMultiplier = ConstU32<2>` (runtime `lib.rs:919`). -/
def challengeCommitteeMultiplier : Nat := 2

/-- `MaxChallengeAttempts = ConstU32<2>` (runtime `lib.rs:923`). -/
def maxChallengeAttempts : Nat := 2

/-- Challenge committee target (`lib.rs:3958-3962`):
`(original * multiplier).min(MaxChallengeCommittee).max(original + 1)`. -/
def challengeCommitteeSize (original : Nat) : Nat :=
  max (min (original * challengeCommitteeMultiplier) maxChallengeCommittee) (original + 1)

theorem challengeCommitteeSize_seven : challengeCommitteeSize auditCommitteeSize = 14 := by
  decide

theorem quorum_fourteen : quorum 14 = 10 := by decide
theorem blockingSize_fourteen : blockingSize 14 = 5 := by decide

/-- Candidates for the challenge committee (`lib.rs:3932-3951`): the
fingerprint-matching pool (already excluding the audited worker) minus the
whole base committee, minus the challenger if the challenger is in that pool. -/
def challengeCandidates (pool : Nat) (challengerInPool : Bool) : Nat :=
  pool - auditCommitteeSize - (if challengerInPool then 1 else 0)

/-- `draw_challenge_committee` succeeds only if there are at least `target`
candidates (`lib.rs:3963-3972`); otherwise the extrinsic fails with
`ChallengeCommitteeUnavailable` (`lib.rs:2437`). -/
def canOpenChallenge (pool : Nat) (challengerInPool : Bool) : Bool :=
  decide (challengeCommitteeSize auditCommitteeSize ≤ challengeCandidates pool challengerInPool)

/-- **Break 4e (small pool: no challenge exists).** With fewer than 21
eligible verifiers no challenge can ever be opened, and with exactly 21 only
a challenger from outside the eligible pool can open one. A captured base
verdict is then final by construction. -/
theorem small_pool_cannot_challenge (pool : Nat) (challengerInPool : Bool)
    (h : pool < 21 ∨ (pool = 21 ∧ challengerInPool = true)) :
    canOpenChallenge pool challengerInPool = false := by
  rw [canOpenChallenge, challengeCommitteeSize_seven]
  simp only [challengeCandidates, auditCommitteeSize]
  cases challengerInPool <;> simp at h ⊢ <;> omega

/-- Instantiation: the pool sizes 7 … 20 at which sampled committees already
run cannot open a challenge at all. -/
example : canOpenChallenge 20 false = false :=
  small_pool_cannot_challenge 20 false (Or.inl (by decide))

/-- A pool of 22 with an in-pool challenger is the smallest that can. -/
example : canOpenChallenge 22 true = true ∧ canOpenChallenge 21 true = false ∧
    canOpenChallenge 21 false = true ∧ canOpenChallenge 20 false = false := by decide

/-- Outcome of the challenge phase for a provisional base verdict `base`.
`remaining` = challenge attempts still allowed; the list holds the tally of
each attempt actually OPENED, in order.

* no attempts left, or nobody opens one before the window closes:
  `prune_settled_audit_votes` finalises `base` (`lib.rs:2915-2955`);
* a determinate second verdict is terminal and replaces `base`, whichever
  way it points (`lib.rs:2537-2582`);
* an inconclusive attempt either exhausts the attempts, finalising `base`
  (`lib.rs:2583-2597`), or re-opens the window (`lib.rs:2626-2640`). -/
def resolveChallenges (base : Bool) : Nat → List (Option Bool) → Bool
  | 0, _ => base
  | _ + 1, [] => base
  | _ + 1, some second :: _ => second
  | remaining + 1, none :: rest => resolveChallenges base remaining rest

/-- The single worker-facing audit result (`none` = INCONCLUSIVE). An
inconclusive base vote is terminal and not challengeable
(`lib.rs:2778-2828`, `2403-2404`). -/
def finalVerdict (base : Option Bool) (attempts : List (Option Bool)) : Option Bool :=
  match base with
  | none => none
  | some v => some (resolveChallenges v maxChallengeAttempts attempts)

/-- **Headline 4f (conditional safety of the challenge).** Suppose the base
committee settled the WRONG verdict `!truth`. Residual assumptions, each a
hypothesis or an explicit shape of the input:

* `CHALLENGER`: a challenge is opened in time — the attempt list is non-empty.
  In the code this needs an honest bonded verifier, other than the audited
  worker, holding the evidence, acting within 600 blocks, and a pool large
  enough (`canOpenChallenge`).
* `hr` (`HONEST-QUORUM-AVAILABLE`, which includes `EVIDENCE-AVAILABLE`): at
  least `quorum 14 = 10` honest members of the 14-member challenge committee
  can still fetch the retained envelope, re-execute it and reveal the truth.
* `hb`: fewer than 10 of its members are Byzantine (automatic from `hr`).

Then the final verdict is the truth. The same holds if the first attempt was
inconclusive and the second satisfies the hypotheses. -/
theorem challenge_restores_truth (truth : Bool) (b r x y : Nat) (rest : List (Option Bool))
    (hr : quorum 14 ≤ r) (hb : b < quorum 14) (hxy : x + y ≤ b) :
    finalVerdict (some (!truth))
        (tally 14 (passVotes truth r x) (failVotes truth r y) true :: rest) = some truth ∧
    finalVerdict (some (!truth))
        (none :: tally 14 (passVotes truth r x) (failVotes truth r y) true :: rest)
      = some truth := by
  rw [honest_quorum_decides 14 b r x y truth hr hb hxy]
  exact ⟨rfl, rfl⟩

/-- Instantiation: 10 honest revealers and 4 Byzantine members voting the lie. -/
example : finalVerdict (some true)
    [tally 14 (passVotes false 10 4) (failVotes false 10 0) true] = some false :=
  (challenge_restores_truth false 4 10 4 0 [] (by decide) (by decide) (by decide)).1

/-- **Break 4g.** Nobody challenges within the window: the wrong verdict is final. -/
theorem unchallenged_wrong_verdict_final (truth : Bool) :
    finalVerdict (some (!truth)) [] = some (!truth) := rfl

example : finalVerdict (some (!false)) [] = some (!false) :=
  unchallenged_wrong_verdict_final false

/-- **Break 4h.** Five Byzantine members on each of the two allowed challenge
committees abstain: both attempts are inconclusive (9 honest reveals are
below the quorum of 10) and the wrong base verdict is finalised. No slash
falls on anyone (`lib.rs:2583-2597`). -/
theorem blocked_challenges_keep_wrong_verdict (truth : Bool) (rest : List (Option Bool)) :
    tally 14 (passVotes truth 9 0) (failVotes truth 9 0) true = none ∧
    finalVerdict (some (!truth)) (none :: none :: rest) = some (!truth) :=
  ⟨minority_blocks_verdict 14 9 truth (by decide), rfl⟩

example : finalVerdict (some (!false)) [none, none] = some (!false) :=
  (blocked_challenges_keep_wrong_verdict false []).2

/-- **Break 4i.** Ten Byzantine members on the challenge committee uphold the
wrong verdict; the honest challenger is the one slashed (`lib.rs:2538-2546`). -/
theorem captured_challenge_upholds (truth : Bool) (rest : List (Option Bool)) :
    finalVerdict (some (!truth))
      (tally 14 (passVotes truth 4 (if truth then 0 else 10))
        (failVotes truth 4 (if truth then 10 else 0)) true :: rest) = some (!truth) := by
  rw [capture_flips_verdict 14 4 10 truth (by decide) (by decide)]
  rfl

example : finalVerdict (some (!false))
    [tally 14 (passVotes false 4 (if false = true then 0 else 10))
      (failVotes false 4 (if false = true then 10 else 0)) true] = some (!false) :=
  captured_challenge_upholds false []

/-- **Break 4j.** A blocked base vote is INCONCLUSIVE and stays so: no
challenge can turn it into the FAIL an honest quorum would have produced. -/
theorem inconclusive_base_is_terminal (attempts : List (Option Bool)) :
    finalVerdict none attempts = none := rfl

example : finalVerdict none [some false] = none := inconclusive_base_is_terminal _

/-- Capturing the base verdict spends Byzantine verifiers: the whole base
committee is excluded from the challenge committee (`lib.rs:3940-3942`). With
at most 9 Byzantine verifiers in the pool, once `j ≥ 5` of them sat on the
base committee, at most 4 remain for the challenge committee, which is below
both its blocking size (5) and its quorum (10). -/
theorem nine_byzantine_cannot_hold_challenge (a j bc : Nat) (ha : a ≤ 9)
    (hj : quorum auditCommitteeSize ≤ j) (hbc : bc ≤ a - j) :
    bc < blockingSize 14 ∧ quorum 14 ≤ 14 - bc := by
  rw [quorum_seven] at hj
  rw [blockingSize_fourteen, quorum_fourteen]
  omega

/-- Ten is enough in the counting model: 5 capture the base committee and 5
others block a challenge committee. -/
example : quorum auditCommitteeSize ≤ 5 ∧ blockingSize 14 ≤ 10 - 5 := by decide

/-! ## §5 Effective audit probability and the collateral inequality

The repository's deterrence condition is `P·K ≥ λ·max(C, (1-P)·R)`
(`task-registry/src/lib.rs:2216-2233`; ADR 0084). `P` there is the SELECTION
rate. What a fabricating worker actually faces is the probability that its
collateral is forfeited, and by `zero_penalty_exits` plus `tally` that needs

* selection, AND
* a base committee with an honest quorum (at most 2 Byzantine of 7) whose
  honest members all reveal — otherwise the vote is INCONCLUSIVE with the
  digest present, which releases `K` (`AuditExit.inconclusiveWithDigest`), AND
* named assumption `EVIDENCE-AVAILABLE`: the worker's off-chain reveal
  envelope is retrievable by those honest members. Without it the forfeiture
  rate is ZERO at any Byzantine count (`data_withholding_beats_honest_work`),
  so every threshold in this section is an upper bound on safety, not a safe
  zone.

The task statement defines `P_eff` with the CAPTURE fraction (≥ 5 Byzantine
of 7). The code makes the BLOCKING fraction (≥ 3 of 7) the binding one for
forfeiture, so the theorems below use blocking; `capture_based_thresholds`
gives the capture-based figure for comparison.

Model `EFFECTIVE-SLASH`: `P_eff = P_select × okNum/okDen` where
`okNum/okDen` is the fraction of committees with an honest quorum.
Named assumption `IND-BEACON`: selection and committee composition are
counted as a product space, although the code derives both from ONE beacon
value (`lib.rs:3739, 3779, 4097-4104`); this is the random-function
idealisation again and fails outright against a grinding block author.
-/

/-- `EconomicSafetyMarginX100 = ConstU32<300>` (runtime `lib.rs:600`): λ = 3. -/
def economicSafetyMarginX100 : Nat := 300

/-- `commitment_collateral` (`task-registry/src/lib.rs:2221-2233`):
`K = ceil(λ·max(C·10⁴, R·(10⁴-P_bps)) / (P_bps·100))`. The final division
rounds UP (`(numerator + denominator - 1) / denominator`). -/
def commitmentCollateral (cost reward : Nat) : Nat :=
  (economicSafetyMarginX100 * max (cost * bpsDenom) (reward * (bpsDenom - auditProbabilityBps))
      + (auditProbabilityBps * 100 - 1)) / (auditProbabilityBps * 100)

/-- The two figures quoted in ADR 0084 / OPEN_ISSUES §1. -/
theorem commitmentCollateral_runtime :
    commitmentCollateral 0 baseRewardPerCommitment = 900 ∧
    commitmentCollateral 125 baseRewardPerCommitment = 1500 := by decide

/-- `P·K ≥ λ·max(C, (1-P)·R)` with `P = pNum/pDen` and `λ = lamX100/100`,
cross-multiplied by `pDen·100`. -/
abbrev Deterred (pNum pDen lamX100 K C R : Nat) : Prop :=
  lamX100 * max (C * pDen) ((pDen - pNum) * R) ≤ pNum * K * 100

/-- At runtime constants the collateral meets the inequality at λ = 3 with
equality, and one unit less does not: there is no slack beyond λ. -/
theorem collateral_is_tight :
    Deterred auditProbabilityBps bpsDenom economicSafetyMarginX100
      (commitmentCollateral 0 baseRewardPerCommitment) 0 baseRewardPerCommitment ∧
    ¬ Deterred auditProbabilityBps bpsDenom economicSafetyMarginX100
      (commitmentCollateral 0 baseRewardPerCommitment - 1) 0 baseRewardPerCommitment := by
  decide

/-- Committees (size 7) with an honest quorum: at most 2 Byzantine members. -/
def honestQuorumCount (V a : Nat) : Nat := totalCommittees V - blockCount V a

/-- **Headline 5a (the margin scales with the honest-quorum fraction).**
If `K` satisfies the inequality at margin `λ` for the selection rate
`pNum/pDen`, then for ANY honest-quorum fraction `okNum/okDen` the effective
forfeiture rate `P_eff = pNum·okNum/(pDen·okDen)` satisfies
`P_eff·K ≥ (λ·okNum/okDen)·max(C, (1-P)·R)` (both sides shown multiplied by
`okDen`). The attacker's gain term keeps the selection rate `P`, because a
blocked audit withholds the reward. So `λ_eff = λ × ok`. -/
theorem effective_margin_scales (pNum pDen lamX100 K C R : Nat)
    (h : Deterred pNum pDen lamX100 K C R) (okNum : Nat) :
    lamX100 * okNum * max (C * pDen) ((pDen - pNum) * R) ≤ pNum * okNum * K * 100 := by
  have h1 := Nat.mul_le_mul_right okNum h
  have e1 : lamX100 * okNum * max (C * pDen) ((pDen - pNum) * R)
      = lamX100 * max (C * pDen) ((pDen - pNum) * R) * okNum := Nat.mul_right_comm _ _ _
  have e2 : pNum * okNum * K * 100 = pNum * K * 100 * okNum := by
    rw [Nat.mul_right_comm pNum okNum K, Nat.mul_right_comm (pNum * K) okNum 100]
  rw [e1, e2]
  exact h1

/-- Instantiation at runtime constants (`K = 900`, `R = 100`, `C = 0`) and the
honest-quorum count of a pool of 21 with 7 Byzantine. -/
example :
    economicSafetyMarginX100 * honestQuorumCount 21 7
        * max (0 * bpsDenom) ((bpsDenom - auditProbabilityBps) * 100)
      ≤ auditProbabilityBps * honestQuorumCount 21 7 * 900 * 100 :=
  effective_margin_scales auditProbabilityBps bpsDenom economicSafetyMarginX100 900 0 100
    (by decide) _

/-- Consequence: while the honest-quorum fraction is at least `1/λ`
(`100·okDen ≤ lamX100·okNum`), fabrication is still deterred at margin 1. -/
theorem deterred_while_honest_quorum_likely (pNum pDen lamX100 K C R : Nat)
    (h : Deterred pNum pDen lamX100 K C R) (okNum okDen : Nat)
    (hok : 100 * okDen ≤ lamX100 * okNum) :
    100 * okDen * max (C * pDen) ((pDen - pNum) * R) ≤ pNum * okNum * K * 100 :=
  Nat.le_trans (Nat.mul_le_mul_right _ hok)
    (effective_margin_scales pNum pDen lamX100 K C R h okNum)

/-- Instantiation at runtime constants: one third Byzantine in a pool of 21
leaves `λ_eff = 3 × 66495/116280`, between 1.71 and 1.72 — eroded, not gone. -/
example :
    100 * totalCommittees 21 * max (0 * bpsDenom) ((bpsDenom - auditProbabilityBps) * 100)
      ≤ auditProbabilityBps * honestQuorumCount 21 7 * 900 * 100 ∧
    171 * totalCommittees 21 < 300 * honestQuorumCount 21 7 ∧
    300 * honestQuorumCount 21 7 < 172 * totalCommittees 21 := by
  refine ⟨deterred_while_honest_quorum_likely auditProbabilityBps bpsDenom
    economicSafetyMarginX100 900 0 100 (by decide) _ _ ?_, ?_, ?_⟩ <;>
  · simp only [honestQuorumCount, totalCommittees, blockCount, atLeastByz_eq_fast,
      choose_eq_chooseFast]
    decide

/-- **Break 5b (λ = 3 is exhausted below a one-third honest-quorum
fraction).** Runtime numbers `K = 900`, `R = 100`, `C = 0`, `P = 25%`: for
every honest-quorum fraction `okNum/okDen < 1/3`, the expected forfeiture
`P_eff·K` is strictly below the expected unaudited reward `(1-P)·R`.
Full fabrication is then positive-expectation per commitment. -/
theorem margin_exhausted_below_one_third (okNum okDen : Nat) (h : 3 * okNum < okDen) :
    auditProbabilityBps * okNum * commitmentCollateral 0 baseRewardPerCommitment
      < (bpsDenom - auditProbabilityBps) * baseRewardPerCommitment * okDen := by
  rw [commitmentCollateral_runtime.1]
  simp only [auditProbabilityBps, bpsDenom, baseRewardPerCommitment]
  omega

/-- **Break 5c (where that happens).** Smallest Byzantine count at which the
honest-quorum fraction drops below 1/3, with the count just before it:
9 of 21, 13 of 30, 28 of 64 — about 43-44% of the pool, NOT one third. -/
theorem margin_exhausted_pools :
    (3 * honestQuorumCount 21 9 < totalCommittees 21 ∧
      totalCommittees 21 ≤ 3 * honestQuorumCount 21 8) ∧
    (3 * honestQuorumCount 30 13 < totalCommittees 30 ∧
      totalCommittees 30 ≤ 3 * honestQuorumCount 30 12) ∧
    (3 * honestQuorumCount 64 28 < totalCommittees 64 ∧
      totalCommittees 64 ≤ 3 * honestQuorumCount 64 27) := by
  simp only [honestQuorumCount, totalCommittees, blockCount, atLeastByz_eq_fast,
    choose_eq_chooseFast]
  decide

/-- Runtime instance of 5b at the first exhausted pool: 9 Byzantine of 21. -/
example :
    auditProbabilityBps * honestQuorumCount 21 9 * commitmentCollateral 0 baseRewardPerCommitment
      < (bpsDenom - auditProbabilityBps) * baseRewardPerCommitment * totalCommittees 21 :=
  margin_exhausted_below_one_third _ _ margin_exhausted_pools.1.1

/-- The literal substitution `P ↦ P_eff` on BOTH sides of the inequality
(gain term `(1-P_eff)·R`) at margin 1, `K = 900`, `R = 100`, `C = 0`: holds at
8 of 21 and 25 of 64 Byzantine, fails at 9 of 21 and 26 of 64. -/
theorem literal_substitution_thresholds :
    Deterred (auditProbabilityBps * honestQuorumCount 21 8) (bpsDenom * totalCommittees 21)
      100 900 0 100 ∧
    ¬ Deterred (auditProbabilityBps * honestQuorumCount 21 9) (bpsDenom * totalCommittees 21)
      100 900 0 100 ∧
    Deterred (auditProbabilityBps * honestQuorumCount 64 25) (bpsDenom * totalCommittees 64)
      100 900 0 100 ∧
    ¬ Deterred (auditProbabilityBps * honestQuorumCount 64 26) (bpsDenom * totalCommittees 64)
      100 900 0 100 := by
  simp only [Deterred, honestQuorumCount, totalCommittees, blockCount, atLeastByz_eq_fast,
    choose_eq_chooseFast]
  decide

/-- The capture-based reading (`P_eff = P × (1 - capture fraction)`, capture =
at least 5 Byzantine of 7): the non-captured fraction drops below 1/3 only at
15 of 21, 22 of 30, 46 of 64 (about 72%). This is NOT the deterrence bound;
blocking (`margin_exhausted_pools`) bites far earlier. -/
theorem capture_based_thresholds :
    (3 * (totalCommittees 21 - captureCount 21 15) < totalCommittees 21 ∧
      totalCommittees 21 ≤ 3 * (totalCommittees 21 - captureCount 21 14)) ∧
    (3 * (totalCommittees 30 - captureCount 30 22) < totalCommittees 30 ∧
      totalCommittees 30 ≤ 3 * (totalCommittees 30 - captureCount 30 21)) ∧
    (3 * (totalCommittees 64 - captureCount 64 46) < totalCommittees 64 ∧
      totalCommittees 64 ≤ 3 * (totalCommittees 64 - captureCount 64 45)) := by
  simp only [totalCommittees, captureCount, atLeastByz_eq_fast, choose_eq_chooseFast]
  decide

/-- **Break 5d (one bit of last-author grinding exhausts λ = 3).** With two
candidate blocks (`grind_selected_count_runtime`, `k = 2`) the selection rate
is `S²/N²`; then `P·K < (1-P)·R` at `K = 900`, `R = 100`, and even
`P·K < 75 = (1-25%)·R`, the gain the collateral was sized against. No
committee collusion is involved. -/
theorem one_bit_grind_exhausts_margin :
    selectingSamples ^ 2 * commitmentCollateral 0 baseRewardPerCommitment
      < (u64Space ^ 2 - selectingSamples ^ 2) * baseRewardPerCommitment ∧
    selectingSamples ^ 2 * commitmentCollateral 0 baseRewardPerCommitment
      < u64Space ^ 2 * 75 := by decide

/-! ## Axiom audit -/

#print axioms selection_count_exact
#print axioms selection_bias_exact
#print axioms no_grinding_uniform_entropy
#print axioms grind_selected_count
#print axioms grind_two_candidates
#print axioms last_mover_never_worse
#print axioms sybil_marginal_count
#print axioms zero_penalty_exits
#print axioms data_withholding_beats_honest_work
#print axioms capture_impossible_below_quorum
#print axioms capture_possible_at_quorum
#print axioms captureTable_exact
#print axioms third_byzantine_pool21
#print axioms no_wrong_verdict_below_quorum
#print axioms honest_quorum_decides
#print axioms minority_blocks_verdict
#print axioms capture_flips_verdict
#print axioms small_pool_cannot_challenge
#print axioms challenge_restores_truth
#print axioms unchallenged_wrong_verdict_final
#print axioms blocked_challenges_keep_wrong_verdict
#print axioms captured_challenge_upholds
#print axioms inconclusive_base_is_terminal
#print axioms effective_margin_scales
#print axioms margin_exhausted_below_one_third
#print axioms margin_exhausted_pools
#print axioms capture_based_thresholds
#print axioms one_bit_grind_exhausts_margin

/- Spec 54 funnel for one cohort of attempted forgeries. Counts are nested
   observations, so the bound needs no independence assumption. Selection
   uses the single-submit VRF here. Batch leaf selection needs its own model.
   In particular a digest alone cannot supply replay evidence (issue 7.1). -/
theorem recovered_le_selected (selected available replayed decided recovered : Nat)
    (ha : available ≤ selected) (hr : replayed ≤ available)
    (hd : decided ≤ replayed) (hc : recovered ≤ decided) :
    recovered ≤ selected ∧ (available = 0 → recovered = 0) := by
  omega

#print axioms recovered_le_selected

end FlchainFormal.Selection
