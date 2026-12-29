import FlchainFormal.Params
import FlchainFormal.Collateral
import FlchainFormal.Detection

/-!
# Distributed path-MoE: what the design's key claims rest on

Checks the claims of the design document "Syngrad 分布式 MoE 训练设计方案"
(written against `4c585472baac`; this file was built against main
`f4e5d00c0f1b`, which differs from it only in two CI workflow files).

Each section states its assumptions in its docstring. Probabilities are
basis-point parameters, as in `Collateral.lean`. Cryptography (VRF, hashes),
floating-point reproducibility of training steps and real training dynamics
are hypotheses, never conclusions.

Theorems whose name starts with `break_` are machine-checked
counterexamples to a property one might want.

Sections 11 to 14 give the corrected rules for the problems those
counterexamples found, with their guarantees:
* 11, routing check: PASS iff no group beats the claimed one by more than
  `2ε` (exact arithmetic). Never fails an honest worker; `2ε` is the least
  safe margin; misroutes by more than `4ε` are caught, and `4ε` is tight.
  A passed record's group is within `4ε` of the best group's score; nothing
  here bounds the record's effect on training beyond that score gap.
* 12, bond: a worker may serve group `g` only with a bond at least
  `max(MinWorkerBond, bondThreshold … R_g C_g)`; the threshold is exact,
  monotone, equals today's rule on today's tasks, and keeps fabrication
  strictly unprofitable when rounds can be released. Every group has a
  finite feasible threshold; whether some worker holds it depends on the
  pool (`servable_iff`, `break_group_unservable_min_pool`). Honest work pays
  only while the release probability `ρ` is bounded
  (`honest_profitable_iff`); a participant who can force a release makes the
  rest of its group work unpaid (`break_forced_release_honest_loses`).
* 13, barrier: after the epoch deadline anyone may crank, which releases
  the still-open groups. The barrier then completes for any number of
  groups; terminal states are never undone; released groups keep their
  parameters, over any number of epochs, and are not carried into the next
  epoch's expectation set (as `complete_epoch_barrier` carries only
  finalized shards). The epoch advances only with no expected group open
  (`advance_needs_terminal`) but possibly with an expected group not
  finalized (`break_release_advances_unfinalized`): which of the two is
  invariant 3 is the ADR decision. `crankBatches_complete` gives the same
  liveness with at most `B` groups touched per crank. Expected landed
  groups are at least `(1 - p) G` for an assumed per-group release bound
  `p`; without release the expected landed fraction equals the on-time
  probability (`expected_landed_no_release`), the same yardstick.
* 14, stall penalty (ADR 0090 takes the first reading of invariant 3): a
  released round slashes each member that missed an on-chain obligation by
  `π` and pays each member that kept them `κ ≤ R` from the slashed amount.
  With `(n - 1)·κ ≤ π` the slashed amount covers every keeper
  (`treasury_nonneg`); an honest member never ends a round below zero
  (`keeper_never_loses`), so participation no longer depends on the release
  probability (`honest_payoff_pen_nonneg`); stalling, alone or by a coalition
  that pays itself, is strictly worse than keeping once outside gains stay
  below `π` (`stall_unprofitable`, `coalition_stall_loses`). A worker's bond
  must reserve `π` for every round it has open, on top of what it already
  backs; a per-round check alone lets one bond back many rounds
  (`break_unreserved_admission`), while the reservation makes every penalty
  collectable (`reserved_stalls_collectable`). Attribution is a
  hypothesis (timely messages are included); `break_missed_inclusion_slashed`
  and `honest_payoff_with_miss_iff` show and price its failure.

Section 1 covers one job per group; `trainAllR_perm` and
`trainAllR_replica_perm` extend it to several replicas aggregated inside
the group by an order-independent rule.
-/

namespace FlchainFormal.MoE

open FlchainFormal.Params

/-! ## 1. Path locality: frozen backbone, expert groups do not interfere

Model. Expert-group parameters are a function `θ : Nat → α` (group id to
that group's experts). The backbone `b : β` (embeddings, attention, norms,
router) is frozen. One local training run of group `g` on data `d` is
`step g b (θ g) d`: it reads the backbone, ONLY group `g`'s experts and the
data, and writes only group `g`'s experts.

Assumption carried by the type of `step` (call it *path locality*): routing
is document level and the per-token router inside each layer is masked to
group `g`'s experts; no auxiliary loss (load balancing, z-loss) couples
groups; the backbone receives no update. Under it the theorems below say:
the verifier of group `g` needs only `(b, θ g, d)`; updates of different
groups commute; an epoch's result is independent of the order in which the
groups' runs are folded in. `break_coupled_updates_order_dependent` shows
that the order independence fails as soon as an update reads another
group. -/

section PathLocality

variable {α β δ : Type}

/-- Replace group `g`'s parameters. -/
def setGroup (θ : Nat → α) (g : Nat) (v : α) : Nat → α :=
  fun h => if h = g then v else θ h

/-- One local training run of group `g`. -/
def trainGroup (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) (g : Nat) (d : δ) :
    Nat → α :=
  setGroup θ g (step g b (θ g) d)

theorem trainGroup_self (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) (g : Nat) (d : δ) :
    trainGroup step b θ g d g = step g b (θ g) d := by
  simp [trainGroup, setGroup]

theorem trainGroup_other (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) {g h : Nat}
    (d : δ) (hne : h ≠ g) : trainGroup step b θ g d h = θ h := by
  simp [trainGroup, setGroup, hne]

/-- **Verifier locality.** Re-executing group `g`'s run gives the same
result for any two global states that agree on group `g`: the verifier needs
the backbone, group `g`'s experts and the batch, and nothing of other
groups. -/
theorem verify_local (step : Nat → β → α → δ → α) (b : β) (θ θ' : Nat → α) (g : Nat) (d : δ)
    (hg : θ g = θ' g) : trainGroup step b θ g d g = trainGroup step b θ' g d g := by
  simp [trainGroup_self, hg]

/-- **Non-interference.** Runs of two different groups commute. -/
theorem trainGroup_comm (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) {g h : Nat}
    (d e : δ) (hgh : g ≠ h) :
    trainGroup step b (trainGroup step b θ g d) h e
      = trainGroup step b (trainGroup step b θ h e) g d := by
  funext x
  have hhg : h ≠ g := Ne.symm hgh
  by_cases hx : x = h
  · subst hx
    simp [trainGroup, setGroup, hhg]
  · by_cases hx' : x = g
    · subst hx'
      simp [trainGroup, setGroup, hgh]
    · simp [trainGroup, setGroup, hx, hx']

/-- Fold a list of `(group, data)` jobs into the global state. -/
def trainAll (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) : List (Nat × δ) → Nat → α
  | [] => θ
  | (g, d) :: js => trainGroup step b (trainAll step b θ js) g d

theorem trainAll_not_mem (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) (g : Nat) :
    ∀ js : List (Nat × δ), g ∉ js.map Prod.fst → trainAll step b θ js g = θ g
  | [], _ => rfl
  | (g0, d0) :: js, h => by
    have hne : g ≠ g0 := fun e => h (by simp [e])
    have hrest : g ∉ js.map Prod.fst := fun hm => h (by simp at hm ⊢; exact Or.inr hm)
    simp only [trainAll]
    rw [trainGroup_other step b _ d0 hne]
    exact trainAll_not_mem step b θ g js hrest

/-- With at most one job per group, group `g` ends at `step g b (θ g) d`
for its job `(g, d)`: it starts from the epoch's global state, whatever
other groups did before or after. -/
theorem trainAll_mem (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) :
    ∀ (js : List (Nat × δ)), (js.map Prod.fst).Nodup → ∀ g d, (g, d) ∈ js →
      trainAll step b θ js g = step g b (θ g) d
  | [], _, _, _, h => by simp at h
  | (g0, d0) :: js, hnd, g, d, hmem => by
    simp only [List.map_cons, List.nodup_cons] at hnd
    obtain ⟨hg0, hnd'⟩ := hnd
    simp only [trainAll]
    rcases List.mem_cons.mp hmem with e | hin
    · cases e
      rw [trainGroup_self, trainAll_not_mem step b θ _ js hg0]
    · have hne : g ≠ g0 := by
        intro e
        apply hg0
        rw [← e]
        exact List.mem_map.mpr ⟨(g, d), hin, rfl⟩
      rw [trainGroup_other step b _ d0 hne]
      exact trainAll_mem step b θ js hnd' g d hin

/-- **Order independence.** Two orderings of the same jobs (one job per
group) give the same epoch result. -/
theorem trainAll_perm (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α)
    (js js' : List (Nat × δ)) (hp : js.Perm js') (hnd : (js.map Prod.fst).Nodup) :
    trainAll step b θ js = trainAll step b θ js' := by
  have hnd' : (js'.map Prod.fst).Nodup := (hp.map Prod.fst).nodup_iff.mp hnd
  funext g
  by_cases hg : g ∈ js.map Prod.fst
  · obtain ⟨⟨g', d⟩, hin, rfl⟩ := List.mem_map.mp hg
    rw [trainAll_mem step b θ js hnd _ d hin,
      trainAll_mem step b θ js' hnd' _ d (hp.mem_iff.mp hin)]
  · have hg' : g ∉ js'.map Prod.fst := fun h => hg ((hp.map Prod.fst).mem_iff.mpr h)
    rw [trainAll_not_mem step b θ g js hg, trainAll_not_mem step b θ g js' hg']

end PathLocality

/-- A coupled update: group `g` reads the sum of groups 0 and 1 (stands for
an unmasked token router, a shared auxiliary loss, or a trained backbone). -/
def coupled (g : Nat) (θ : Nat → Nat) : Nat → Nat := setGroup θ g (θ 0 + θ 1)

/-- BREAK: once one group's update reads another group, the epoch result
depends on the order of the runs (here group 0 ends at 2 or at 3). -/
theorem break_coupled_updates_order_dependent :
    coupled 1 (coupled 0 (fun _ => 1)) 0 = 2 ∧ coupled 0 (coupled 1 (fun _ => 1)) 0 = 3 := by
  decide

section Replicas
variable {α β δ : Type}

/-- One group's run with replicas: each replica runs `step` on its own data from the
same start, and `agg` combines the replica results (MAD/median aggregation in the
design). -/
def stepR (step : Nat → β → α → δ → α) (agg : Nat → List α → α) :
    Nat → β → α → List δ → α :=
  fun g b x ds => agg g (ds.map (step g b x))

/-- **Order independence with replicas.**  Several replicas per group, aggregated
inside the group: two orderings of the groups' jobs give the same epoch result
(one job per group, each job carrying all of that group's replicas). -/
theorem trainAllR_perm (step : Nat → β → α → δ → α) (agg : Nat → List α → α) (b : β)
    (θ : Nat → α) (js js' : List (Nat × List δ)) (hp : js.Perm js')
    (hnd : (js.map Prod.fst).Nodup) :
    trainAll (stepR step agg) b θ js = trainAll (stepR step agg) b θ js' :=
  trainAll_perm _ b θ js js' hp hnd

/-- **Replica order does not matter** when the aggregation rule ignores order
(a median or MAD computed on sorted values does): a group's result is the same for
any order of its replicas. -/
theorem stepR_replica_perm (step : Nat → β → α → δ → α) (agg : Nat → List α → α)
    (hagg : ∀ g (l l' : List α), l.Perm l' → agg g l = agg g l')
    (g : Nat) (b : β) (x : α) {ds ds' : List δ} (hp : ds.Perm ds') :
    stepR step agg g b x ds = stepR step agg g b x ds' :=
  hagg g _ _ (hp.map _)

/-- Whole epoch: replacing every job's replica list by a permutation of it leaves
the epoch result unchanged. -/
theorem trainAllR_replica_perm (step : Nat → β → α → δ → α) (agg : Nat → List α → α)
    (hagg : ∀ g (l l' : List α), l.Perm l' → agg g l = agg g l') (b : β) (θ : Nat → α)
    (f : Nat × List δ → List δ) :
    ∀ js : List (Nat × List δ), (∀ j ∈ js, (f j).Perm j.2) →
      trainAll (stepR step agg) b θ (js.map fun j => (j.1, f j)) =
        trainAll (stepR step agg) b θ js
  | [], _ => rfl
  | (g, ds) :: js, h => by
    simp only [List.map_cons, trainAll]
    rw [trainAllR_replica_perm step agg hagg b θ f js (fun j hj => h j (by simp [hj]))]
    unfold trainGroup
    rw [stepR_replica_perm step agg hagg g b _ (h (g, ds) (by simp))]

end Replicas

/-- BREAK: an aggregation that depends on replica order (here "take the first
replica") makes the group's result depend on the order the replicas arrive in. -/
theorem break_order_dependent_aggregation :
    stepR (fun _ _ (_ : Nat) (d : Nat) => d) (fun _ l => l.headD 0) 0 () 0 [1, 2] ≠
      stepR (fun _ _ (_ : Nat) (d : Nat) => d) (fun _ l => l.headD 0) 0 () 0 [2, 1] := by
  decide

/-! ## 2. Per-group collateral deters every fabrication pattern

Model: `Collateral.lean` §3 (finite joint audit distribution `Ω`, any
correlation; each commitment audited with marginal exactly `P`; a selected
fabrication is always caught; honest work always passes). Each element of
the list is one commitment `(worker, task, epoch, group)`; a worker holding
several groups, or several workers in one group, are just several elements.
Each group `g` has its own reward `R_g`, declared cost `C_g` and true cost
`c_g`, and its collateral is computed from `(R_g, C_g)`. -/

open FlchainFormal.Collateral

/-- Economics of one expert group. -/
structure GroupEcon where
  R : Nat
  C : Nat
  c : Nat

/-- The commitment a worker makes on group `e`, with per-group collateral. -/
def groupCommitment (P m : Nat) (e : GroupEcon) : Commitment :=
  { R := e.R, c := e.c, C := e.C, K := collateralNat P m e.R e.C }

theorem groupCommitment_well (P m : Nat) (hP0 : 0 < P) (e : GroupEcon) (hc : e.c ≤ e.C)
    (hR : 0 < e.R) : WellCollateralised P m (groupCommitment P m e) :=
  ⟨collateralNat_sufficient P m e.R e.C hP0, hc, hR⟩

/-- **Per-group deterrence.** For any multiset of group commitments, any set
of them fully fabricated, any joint audit distribution with marginal `P`, and
any non-negative extra bond loss, the expected total payoff is strictly below
honest work on all of them. "Fabricated" is the `Collateral.lean` notion: an
audited fabrication is always caught. Partial deviation, caught only with
the probability that a sampled site lands on it, is the subject of the
sampled audit (`AuditScale.lean`, PR #219), not of this theorem. -/
theorem per_group_any_fabrication_strictly_loses (P m : Nat) (hP0 : 0 < P) (hP : P ≤ 10000)
    (hm : 100 ≤ m) (Ω : List World) (hW : 0 < totalWeight Ω)
    (hmarg : ∀ i, 10000 * auditWeight i Ω = P * totalWeight Ω)
    (σ : Nat → Bool) (gs : List GroupEcon) (hgs : ∀ e ∈ gs, e.c ≤ e.C ∧ 0 < e.R)
    (hex : ∃ j, j < gs.length ∧ σ j = true) (slash : (Nat → Bool) → Nat) :
    expect (fun a => realizedTotal σ a 0 (gs.map (groupCommitment P m)) - (slash a : Int)) Ω
      < expect (fun a => realizedTotal allHonest a 0 (gs.map (groupCommitment P m))) Ω := by
  apply any_fabrication_strictly_loses P m hP0 hP hm Ω hW hmarg σ _ _ _ slash
  · intro x hx
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hx
    exact groupCommitment_well P m hP0 e (hgs e he).1 (hgs e he).2
  · simpa using hex

/-- BREAK: a task-level collateral does not protect a better-paid group.
The runtime collateral for `R = 100, C = 125` is `K = 1500`. A group paid
`600` per commitment under that same `K` makes full fabrication strictly
profitable against abstaining, and better than honest work whenever the
group's true cost exceeds `525`. So `K` must be computed from each group's
own `R_g` (and `C_g`), as the design says. -/
theorem break_task_level_collateral_big_group :
    commitmentCollateral auditProbabilityBps marginX100 baseRewardPerCommitment 125 = some 1500 ∧
    0 < fabPayoffGen auditProbabilityBps 0 600 1500 0 ∧
    honestPayoff 600 526 < fabPayoffGen auditProbabilityBps 0 600 1500 0 := by
  decide

/-- **The admission rule caps every group's economics at the current bond.**
`ensure_economically_deterred` checks
`B * P * f * 100 >= m * max(C * 10^4, R * (10^4 - P)) * 10^4` with
`B = MinWorkerBond`. At runtime constants that holds exactly when the
declared per-commitment cost is at most 125 and the per-commitment reward at
most 166. Keeping `MinWorkerBond = 15000` therefore caps `C_g <= 125` and
`R_g <= 166` for every group, whatever its size. -/
theorem runtime_bond_inequality_iff (R C : Nat) :
    BondInequality minWorkerBond auditProbabilityBps auditFailureSlashBps marginX100 R C
      ↔ C ≤ 125 ∧ R ≤ 166 := by
  unfold BondInequality required
  simp only [minWorkerBond, auditProbabilityBps, auditFailureSlashBps, marginX100]
  rw [Nat.max_def]
  split <;> omega

/-- Combined with the reward constant (`MaxRewardPerCommitment = 100`): on a
group whose true cost per commitment is above 100, honest work has negative
expected payoff, so no rational worker serves it honestly. -/
theorem break_group_cost_above_reward (c : Nat) (h : 100 < c) :
    honestPayoff baseRewardPerCommitment c < 0 := by
  rw [honest_negative_iff]
  simp only [baseRewardPerCommitment]
  omega

/-! ## 3. The routing check must tolerate floating-point disagreement

Model. Worker and verifier compute router scores `sw h`, `sv h` for every
group `h < G` (on different hardware). Bounded disagreement: every score
differs by at most `ε`. The worker routes a record to its own top-scoring
group. The design's rule "route(record) != g ⇒ FAIL" uses the verifier's
argmax; the corrected rule FAILs only when some other group beats `g` by
more than `2ε` on the verifier's scores. -/

/-- Worker's router scores in the counterexample. -/
def swEx (h : Nat) : Int := if h = 0 then 1 else 0

/-- Verifier's router scores in the counterexample. -/
def svEx (h : Nat) : Int := if h = 0 then 0 else 1

/-- BREAK: an honest worker can be failed by the exact-argmax rule. Two
groups, `ε = 1`: the worker's scores `(1, 0)` route to group 0, the
verifier's `(0, 1)` (each within `ε`) route to group 1. -/
theorem break_exact_routing_check_fails_honest :
    (∀ h, svEx h ≤ swEx h + 1 ∧ swEx h ≤ svEx h + 1) ∧ swEx 1 < swEx 0 ∧ svEx 0 < svEx 1 := by
  refine ⟨fun h => ?_, by decide, by decide⟩
  by_cases h0 : h = 0 <;> simp [swEx, svEx, h0]

/-- Margin rule, soundness for honest workers: if `g` is the worker's top
group and the verifier sees some `h` beating `g` by more than `2ε`, the
disagreement bound is violated. So an honest worker is never failed. -/
theorem margin_rule_never_fails_honest (sw sv : Nat → Int) (ε : Int) (g h : Nat)
    (hclose : ∀ x, sv x ≤ sw x + ε ∧ sw x ≤ sv x + ε)
    (htop : sw h ≤ sw g) : ¬ (sv g + 2 * ε < sv h) := by
  have h1 := hclose g
  have h2 := hclose h
  omega

/-- Margin rule, completeness: a record the worker filed under `g` while the
honest score of some `h` is more than `4ε` above `g` (worker's own
computation) is flagged on the verifier's scores. -/
theorem margin_rule_catches_clear_misroute (sw sv : Nat → Int) (ε : Int) (g h : Nat)
    (hclose : ∀ x, sv x ≤ sw x + ε ∧ sw x ≤ sv x + ε)
    (hmis : sw g + 4 * ε < sw h) : sv g + 2 * ε < sv h := by
  have h1 := hclose g
  have h2 := hclose h
  omega

/-- If the worker's top group wins by more than `2ε`, worker and verifier
agree on the route. -/
theorem argmax_agrees_beyond_margin (sw sv : Nat → Int) (ε : Int) (g h : Nat)
    (hclose : ∀ x, sv x ≤ sw x + ε ∧ sw x ≤ sv x + ε)
    (hgap : sw h + 2 * ε < sw g) : sv h < sv g := by
  have h1 := hclose g
  have h2 := hclose h
  omega

/-- A misrouted step is caught exactly like a skipped step: if `j` of `k`
steps carry at least one misrouted record and the check on an opened step
is certain, the three uniform anchors catch it with probability at least
`j / k` (`Detection.detect_ge_linear`). -/
theorem misrouted_steps_detect_ge_linear {k j : Nat} (hj : j ≤ k) :
    j * Detection.evadeDen k ≤ k * (Detection.evadeDen k - Detection.evadeNum k j) :=
  Detection.detect_ge_linear hj

/-! ## 4. Splitting a reward pool across groups: conservation up to dust

Model: a pool is split across groups by weights `w_g` with floor division,
as every payout in `rewards` rounds down. -/

/-- Group shares with floor division. -/
def shares (pool W : Nat) (ws : List Nat) : List Nat := ws.map (fun w => pool * w / W)

theorem shares_mul_le (pool W : Nat) :
    ∀ ws : List Nat, W * (shares pool W ws).sum ≤ pool * ws.sum
  | [] => by simp [shares]
  | w :: ws => by
    have ih := shares_mul_le pool W ws
    have h1 : W * (pool * w / W) ≤ pool * w := Nat.mul_div_le (pool * w) W
    simp only [shares, List.map_cons, List.sum_cons] at ih ⊢
    rw [Nat.mul_add, Nat.mul_add]
    omega

theorem shares_mul_ge (pool W : Nat) (hW : 0 < W) :
    ∀ ws : List Nat, pool * ws.sum + ws.length ≤ W * ((shares pool W ws).sum + ws.length)
  | [] => by simp [shares]
  | w :: ws => by
    have ih := shares_mul_ge pool W hW ws
    have h1 := Nat.div_add_mod (pool * w) W
    have h2 := Nat.mod_lt (pool * w) hW
    simp only [shares, List.map_cons, List.sum_cons, List.length_cons] at ih ⊢
    have e : W * (pool * w / W + (List.map (fun w => pool * w / W) ws).sum + (ws.length + 1))
        = W * (pool * w / W) + W * ((List.map (fun w => pool * w / W) ws).sum + ws.length)
          + W := by
      simp only [Nat.mul_add, Nat.mul_one]; omega
    have hq : pool * w + 1 ≤ W * (pool * w / W) + W := by omega
    rw [e, Nat.mul_add pool w]
    omega

/-- **Conservation.** Splitting never pays out more than the pool. -/
theorem shares_le_pool (pool : Nat) (ws : List Nat) (hW : 0 < ws.sum) :
    (shares pool ws.sum ws).sum ≤ pool := by
  have h := shares_mul_le pool ws.sum ws
  rw [Nat.mul_comm pool] at h
  exact Nat.le_of_mul_le_mul_left h hW

/-- **Dust bound.** What stays unpaid is less than the number of groups, so
a conserving split needs an explicit dust bucket (or the remainder carried
over), not an exact-equality check. -/
theorem pool_lt_shares_add_groups (pool : Nat) (ws : List Nat) (hW : 0 < ws.sum)
    (hne : ws ≠ []) : pool < (shares pool ws.sum ws).sum + ws.length := by
  have h := shares_mul_ge pool ws.sum hW ws
  have hlen : 0 < ws.length := List.length_pos_iff.mpr hne
  have h2 : ws.sum * pool < ws.sum * ((shares pool ws.sum ws).sum + ws.length) := by
    rw [Nat.mul_comm ws.sum pool]; omega
  exact Nat.lt_of_mul_lt_mul_left h2

/-- The dust is real: three equal groups sharing a pool of 100 are paid 99. -/
theorem break_exact_split :
    (shares 100 ([1, 1, 1] : List Nat).sum [1, 1, 1]).sum = 99 := by decide

/-! ## 5. The epoch barrier: safety is free, liveness decays with the number of groups

Model: an epoch closes only when every group `g < G` has closed its round
(`docs/PER_SHARD_ROUNDS.md`). `a g = true` in a weighted world means group
`g` is stuck this epoch. -/

/-- Some group below `G` is stuck. -/
def anyStuck (a : Nat → Bool) : Nat → Bool
  | 0 => false
  | n + 1 => a n || anyStuck a n

/-- Weight of the worlds where the epoch stalls. -/
def stallWeight (G : Nat) : List World → Nat
  | [] => 0
  | (w, a) :: rest => (if anyStuck a G then w else 0) + stallWeight G rest

/-- Sum over groups of the weight of worlds where that group is stuck. -/
def sumStuck (Ω : List World) : Nat → Nat
  | 0 => 0
  | n + 1 => auditWeight n Ω + sumStuck Ω n

theorem anyStuck_ind_le (a : Nat → Bool) (w : Nat) :
    ∀ G, (if anyStuck a G then w else 0) ≤ sumStuck [(w, a)] G
  | 0 => by simp [anyStuck, sumStuck]
  | n + 1 => by
    have ih := anyStuck_ind_le a w n
    simp only [anyStuck, sumStuck, auditWeight, Nat.add_zero]
    rcases Bool.eq_false_or_eq_true (a n) with ha | ha
    · simp [ha]
    · simp only [ha, Bool.false_or, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
      exact ih

theorem sumStuck_cons (w : Nat) (a : Nat → Bool) (rest : List World) :
    ∀ G, sumStuck ((w, a) :: rest) G = sumStuck [(w, a)] G + sumStuck rest G
  | 0 => rfl
  | n + 1 => by
    simp only [sumStuck, auditWeight, Nat.add_zero]
    rw [sumStuck_cons w a rest n]
    omega

/-- **Union bound, no independence assumed.** The probability that the
epoch stalls is at most the sum of the groups' stall probabilities. -/
theorem stall_le_sum (G : Nat) : ∀ Ω : List World, stallWeight G Ω ≤ sumStuck Ω G
  | [] => by simp [stallWeight]
  | (w, a) :: rest => by
    simp only [stallWeight]
    rw [sumStuck_cons]
    have := anyStuck_ind_le a w G
    have := stall_le_sum G rest
    omega

/-- With independent groups each stuck with probability 1 %, 16 groups
close the epoch only about 85 % of the time: `0.85 <= 0.99^16 < 0.86`. -/
theorem barrier_sixteen_groups_one_percent :
    85 * 100 ^ 16 ≤ 100 * 99 ^ 16 ∧ 100 * 99 ^ 16 < 86 * 100 ^ 16 := by decide

/-- And 64 groups (`MaxTaskShards`) only about 52 % of the time. -/
theorem barrier_sixty_four_groups_one_percent :
    52 * 100 ^ 64 ≤ 100 * 99 ^ 64 ∧ 100 * 99 ^ 64 < 53 * 100 ^ 64 := by decide

/-! ## 6. Replica and shard limits at runtime constants -/

/-- `MaxAssignmentsPerTask = 64` and `MaxVerifiedCommitmentsPerTask = 64`
(`chain/runtime/src/lib.rs:590`, `:881`); `MinRobustCohort = 5`. -/
def maxPerTask : Nat := 64

/-- With 5 replicas per group (so the MAD statistic runs), at most 12 groups
fit the current per-task caps; 16 groups need 80. -/
theorem replicas_fit_iff (G : Nat) : minRobustCohort * G ≤ maxPerTask ↔ G ≤ 12 := by
  simp only [minRobustCohort, maxPerTask]; omega

theorem sixteen_groups_exceed_caps : maxPerTask < minRobustCohort * 16 := by decide

/-! ## 7. Audit cost: linear in group size, invariant under how the experts are split

Model. A group of `n` parameters is audited with probability `P` bps by a
committee of `q` verifiers; each verifier downloads `b * n` bytes (`b` bytes
per parameter for the opened states). The worker uploads `u * n` bytes per
commitment. `r` replicas per group. -/

/-- Expected verifier download for one commitment, times `10_000`. -/
def auditBytes (P q b n : Nat) : Nat := P * q * b * n

/-- Expected verifier download for all commitments of an epoch, times `10_000`. -/
def epochAuditBytes (P q b r : Nat) (sizes : List Nat) : Nat :=
  (sizes.map (fun n => r * auditBytes P q b n)).sum

theorem epochAuditBytes_eq (P q b r : Nat) :
    ∀ sizes : List Nat, epochAuditBytes P q b r sizes = r * P * q * b * sizes.sum
  | [] => by simp [epochAuditBytes]
  | n :: ns => by
    have ih := epochAuditBytes_eq P q b r ns
    simp only [epochAuditBytes, auditBytes, List.map_cons, List.sum_cons] at ih ⊢
    rw [ih, Nat.mul_add]
    simp only [Nat.mul_assoc]

/-- **Partition invariance.** Two ways of cutting the same total number of
expert parameters into groups cost the verifiers the same per epoch.
Smaller groups lower the cost of ONE audit, never the total. -/
theorem epochAuditBytes_partition_invariant (P q b r : Nat) (xs ys : List Nat)
    (h : xs.sum = ys.sum) : epochAuditBytes P q b r xs = epochAuditBytes P q b r ys := by
  rw [epochAuditBytes_eq, epochAuditBytes_eq, h]

/-- Ratio of verifier traffic to worker upload, `P * q * b / (10_000 * u)`,
at runtime `P = 25 %`, `q = 7`, FP32 uploads (`u = 4`):
* `b = 36` (three opened start states of weights plus Adam moments, the
  design's own estimate) gives 15.75;
* `b = 80` (five opened steps, each with `θ_{i-1}`, two Adam moments and
  `θ_i` in FP32, the shape the current reveal format documents) gives 35. -/
theorem audit_traffic_ratio :
    auditBytes auditProbabilityBps minAuditCommitteeSize 36 1 * 100 = 1575 * (10000 * 4) ∧
    auditBytes auditProbabilityBps minAuditCommitteeSize 80 1 = 35 * (10000 * 4) := by
  decide

/-! ## 8. What a trillion-parameter model needs under path-MoE -/

/-- To keep each group at or below `2 * 10^8` trainable parameters (the
design's 24 GB-per-node point) with a `10^9` backbone, a `10^12` model needs
at least 4 995 groups. -/
theorem trillion_needs_groups (G : Nat) (h : 10 ^ 12 ≤ 10 ^ 9 + G * (2 * 10 ^ 8)) :
    4995 ≤ G := by
  omega

/-- With 5 replicas, that is at least 24 975 commitments per task and
epoch, 390 times the current per-task cap of 64. -/
theorem trillion_commitments : 5 * 4995 = 24975 ∧ 390 * maxPerTask < 24975 := by decide

/-- Conversely, with at most `MaxTaskShards = 64` groups each group holds at
least `(10^12 - 10^9) / 64 > 1.5 * 10^10` parameters: about 250 GB of FP32
AdamW state (16 bytes per parameter) per node. -/
theorem trillion_with_64_groups (n : Nat) (h : 10 ^ 12 ≤ 10 ^ 9 + 64 * n) :
    15 * 10 ^ 9 < n ∧ 240 * 10 ^ 9 < 16 * n := by
  omega

/-- Per epoch at that scale (`10^12 - 10^9` expert parameters, 5 replicas,
`P = 25 %`, committee 7, `b = 36`): verifiers download more than `3 * 10^14`
bytes (300 TB), whatever the split. -/
theorem trillion_epoch_audit_bytes :
    3 * 10 ^ 14 * 10000 ≤ 5 * auditProbabilityBps * minAuditCommitteeSize * 36 * (10 ^ 12 - 10 ^ 9) := by
  decide

/-! ## 9. Linking the shared-backbone commitment to the expert commitment

Assumption: the transcript root is a binding commitment, modelled as an
injective function `H` on transcripts (collision resistance, not proved).
Both commitments of one run carry the same root `r`. -/

/-- Any two openings accepted against the same root are the same transcript. -/
theorem linked_openings_agree {T Rt : Type} (H : T → Rt) (hinj : Function.Injective H)
    (r : Rt) (o₁ o₂ : T) (h₁ : H o₁ = r) (h₂ : H o₂ = r) : o₁ = o₂ :=
  hinj (h₁.trans h₂.symm)

/-- Weight of worlds where commitment `i` or `j` is audited. -/
def eitherWeight (i j : Nat) : List World → Nat
  | [] => 0
  | (w, a) :: rest => (if a i || a j then w else 0) + eitherWeight i j rest

/-- Linked commitments are checked at least as often as either one alone,
for any joint distribution. -/
theorem eitherWeight_ge (i j : Nat) :
    ∀ Ω : List World, auditWeight i Ω ≤ eitherWeight i j Ω ∧ auditWeight j Ω ≤ eitherWeight i j Ω
  | [] => ⟨Nat.le_refl _, Nat.le_refl _⟩
  | (w, a) :: rest => by
    have ih := eitherWeight_ge i j rest
    simp only [auditWeight, eitherWeight]
    cases a i <;> cases a j <;> simp <;> omega

/-! ## 10. Arithmetic of the design's memory estimates -/

/-- Backbone `10^9` in BF16 is 2 GB; a group of `2 * 10^8` trainable
parameters at 16 bytes is 3.2 GB; 16 such groups make `4.2 * 10^9`
parameters, of which a node holds `1.2 * 10^9`. -/
theorem design_memory_arithmetic :
    10 ^ 9 * 2 = 2 * 10 ^ 9 ∧ 2 * 10 ^ 8 * 16 = 32 * 10 ^ 8 ∧
    10 ^ 9 + 16 * (2 * 10 ^ 8) = 42 * 10 ^ 8 ∧ 10 ^ 9 + 2 * 10 ^ 8 = 12 * 10 ^ 8 := by
  decide

/-! ## 11. Fix 1: the routing check with a `2ε` margin -/

/-- Two score vectors over groups `h < G` differ by at most `ε` each. -/
def ScoresClose (G : Nat) (ε : Int) (s t : Nat → Int) : Prop :=
  ∀ h, h < G → s h ≤ t h + ε ∧ t h ≤ s h + ε

/-- An honest worker files a record under a top-scoring group of its own
scores (ties broken in any way). -/
def HonestRoute (G : Nat) (sw : Nat → Int) (g : Nat) : Prop :=
  g < G ∧ ∀ h, h < G → sw h ≤ sw g

/-- The verifier's check with margin `δ`: PASS iff no group beats the filed
group `g` by more than `δ` on the verifier's own scores. -/
def RoutePassWith (G : Nat) (δ : Int) (sv : Nat → Int) (g : Nat) : Prop :=
  ∀ h, h < G → sv h ≤ sv g + δ

/-- The corrected rule: margin `2ε`. -/
def RoutePass (G : Nat) (ε : Int) (sv : Nat → Int) (g : Nat) : Prop :=
  RoutePassWith G (2 * ε) sv g

instance (G : Nat) (δ : Int) (sv : Nat → Int) (g : Nat) :
    Decidable (RoutePassWith G δ sv g) :=
  inferInstanceAs (Decidable (∀ h, h < G → sv h ≤ sv g + δ))

/-- **No false FAIL.** An honest worker passes every verifier whose scores
are within `ε` of its own, whatever the number of groups. -/
theorem route_pass_of_honest (G : Nat) (ε : Int) (sw sv : Nat → Int) (g : Nat)
    (hclose : ScoresClose G ε sw sv) (hon : HonestRoute G sw g) : RoutePass G ε sv g := by
  intro h hh
  have h1 := hclose g hon.1
  have h2 := hclose h hh
  have h3 := hon.2 h hh
  omega

/-- **`2ε` is the least safe margin.** For any margin `δ < 2ε` there is an
honest worker (two groups, a tie on its own scores) whom some verifier within
`ε` fails. So the margin cannot be shrunk without wronging honest workers;
with exact integer routing (`ε = 0`) the margin is `0`. -/
theorem route_margin_least (ε δ : Int) (hε : 0 ≤ ε) (hδ : δ < 2 * ε) :
    ∃ sw sv : Nat → Int, ScoresClose 2 ε sw sv ∧ HonestRoute 2 sw 0 ∧
      ¬ RoutePassWith 2 δ sv 0 := by
  refine ⟨fun _ => 0, fun h => if h = 0 then -ε else ε, ?_, ?_, ?_⟩
  · intro h _
    by_cases h0 : h = 0 <;> simp [h0] <;> omega
  · exact ⟨by decide, fun h _ => Int.le_refl 0⟩
  · intro hp
    have := hp 1 (by decide)
    simp at this
    omega

/-- **Clear misroutes are caught.** Let `s` be any score vector within `ε`
of the verifier's (the worker's own honest computation, or any other
machine's). If some group `h` beats the filed group `g` by more than `4ε`
under `s`, the verifier FAILs the record. -/
theorem route_fail_of_clear_misroute (G : Nat) (ε : Int) (s sv : Nat → Int) (g h : Nat)
    (hg : g < G) (hh : h < G) (hclose : ScoresClose G ε s sv) (hmis : s g + 4 * ε < s h) :
    ¬ RoutePass G ε sv g := by
  intro hp
  have h1 := hclose g hg
  have h2 := hclose h hh
  have h3 := hp h hh
  omega

/-- **`4ε` is the least detection gap.** A record whose filed group trails
another by exactly `4ε` can pass. -/
theorem route_detection_gap_least (ε : Int) (hε : 0 ≤ ε) :
    ∃ s sv : Nat → Int, ScoresClose 2 ε s sv ∧ s 0 + 4 * ε = s 1 ∧ RoutePass 2 ε sv 0 := by
  refine ⟨fun h => if h = 0 then 0 else 4 * ε, fun h => if h = 0 then ε else 3 * ε, ?_, ?_, ?_⟩
  · intro h _
    by_cases h0 : h = 0 <;> simp [h0] <;> omega
  · simp
  · intro h hh
    by_cases h0 : h = 0 <;> simp [h0] <;> omega

/-- **What PASS guarantees.** A record that passes is filed under a group
within `4ε` of the best group, under every score vector within `ε` of the
verifier's. The worker's freedom is confined to records whose top two groups
are within `4ε`. -/
theorem route_pass_near_optimal (G : Nat) (ε : Int) (s sv : Nat → Int) (g : Nat)
    (hg : g < G) (hclose : ScoresClose G ε s sv) (hp : RoutePass G ε sv g) :
    ∀ h, h < G → s h ≤ s g + 4 * ε := by
  intro h hh
  have h1 := hclose g hg
  have h2 := hclose h hh
  have h3 := hp h hh
  omega

/-- **Every committee member agrees on honest records.** Any number of
verifiers, each within `ε` of the worker, all PASS an honest record; so the
committee verdict on it is PASS whatever the vote rule. -/
theorem route_committee_pass (G : Nat) (ε : Int) (sw : Nat → Int) (g : Nat)
    (vs : List (Nat → Int)) (hclose : ∀ sv ∈ vs, ScoresClose G ε sw sv)
    (hon : HonestRoute G sw g) : ∀ sv ∈ vs, RoutePass G ε sv g :=
  fun sv hsv => route_pass_of_honest G ε sw sv g (hclose sv hsv) hon

theorem int_mul_le_mul_iff_of_pos (c a b : Int) (hc : 0 < c) : c * a ≤ c * b ↔ a ≤ b := by
  constructor
  · intro h
    exact Int.le_of_mul_le_mul_left h hc
  · intro h
    exact Int.mul_le_mul_of_nonneg_left h (Int.le_of_lt hc)

/-- **Integer scores lose nothing.** Every finite IEEE float is a dyadic
rational, so a finite set of scores and `ε` become integers after one common
scaling by a power of two. The check is invariant under any positive
scaling, so the integer model is exact for floats, provided the verifier
evaluates the comparison exactly (not in floating point). -/
theorem routePass_scale (G : Nat) (c δ : Int) (hc : 0 < c) (sv : Nat → Int) (g : Nat) :
    RoutePassWith G (c * δ) (fun h => c * sv h) g ↔ RoutePassWith G δ sv g := by
  unfold RoutePassWith
  constructor
  · intro hp h hh
    have := hp h hh
    rw [← Int.mul_add] at this
    exact (int_mul_le_mul_iff_of_pos c _ _ hc).mp this
  · intro hp h hh
    rw [← Int.mul_add]
    exact (int_mul_le_mul_iff_of_pos c _ _ hc).mpr (hp h hh)

open FlchainFormal.Params FlchainFormal.Collateral

/-! ## 12. Fix 2: a bond threshold per expert group -/

/-- The least bond `B` for which the admission inequality
`B * P * f * 100 >= required P m R C * 10^4` holds for a group with
per-commitment reward `R` and declared cost `C` (ceiling division). -/
def bondThreshold (P f m R C : Nat) : Nat :=
  (required P m R C * 10000 + (P * f * 100 - 1)) / (P * f * 100)

theorem bond_mul_eq (B P f : Nat) : B * P * f * 100 = P * f * 100 * B := by
  rw [Nat.mul_comm (P * f * 100) B]
  simp only [Nat.mul_assoc]

theorem bondThreshold_sufficient (P f m R C : Nat) (hP : 0 < P) (hf : 0 < f) :
    BondInequality (bondThreshold P f m R C) P f m R C := by
  unfold BondInequality bondThreshold
  rw [bond_mul_eq]
  have hd : 0 < P * f * 100 := Nat.mul_pos (Nat.mul_pos hP hf) (by decide)
  exact ceilDiv_sufficient _ _ hd

theorem bondThreshold_least (B P f m R C : Nat) (hP : 0 < P) (hf : 0 < f)
    (h : BondInequality B P f m R C) : bondThreshold P f m R C ≤ B := by
  unfold BondInequality at h
  rw [bond_mul_eq] at h
  unfold bondThreshold
  have hd : 0 < P * f * 100 := Nat.mul_pos (Nat.mul_pos hP hf) (by decide)
  exact ceilDiv_least _ _ _ hd h

theorem bondInequality_mono (B B' P f m R C : Nat) (hB : B ≤ B')
    (h : BondInequality B P f m R C) : BondInequality B' P f m R C := by
  unfold BondInequality at *
  have : B * P * f * 100 ≤ B' * P * f * 100 :=
    Nat.mul_le_mul_right 100 (Nat.mul_le_mul_right f (Nat.mul_le_mul_right P hB))
  omega

/-- **The threshold is exact.** A bond passes the admission inequality for a
group iff it is at least that group's threshold. -/
theorem bondThreshold_le_iff (B P f m R C : Nat) (hP : 0 < P) (hf : 0 < f) :
    bondThreshold P f m R C ≤ B ↔ BondInequality B P f m R C :=
  ⟨fun h => bondInequality_mono _ _ P f m R C h (bondThreshold_sufficient P f m R C hP hf),
   bondThreshold_least B P f m R C hP hf⟩

theorem required_mono (P m R R' C C' : Nat) (hR : R ≤ R') (hC : C ≤ C') :
    required P m R C ≤ required P m R' C' := by
  unfold required
  apply Nat.mul_le_mul_left
  have h1 : C * 10000 ≤ C' * 10000 := Nat.mul_le_mul_right _ hC
  have h2 : R * (10000 - P) ≤ R' * (10000 - P) := Nat.mul_le_mul_right _ hR
  omega

/-- Bigger or better-paid groups never need a smaller bond. -/
theorem bondThreshold_mono (P f m R R' C C' : Nat) (hR : R ≤ R') (hC : C ≤ C') :
    bondThreshold P f m R C ≤ bondThreshold P f m R' C' := by
  unfold bondThreshold
  exact Nat.div_le_div_right
    (Nat.add_le_add_right (Nat.mul_le_mul_right 10000 (required_mono P m R R' C C' hR hC)) _)

/-- **Backward compatible.** At runtime constants a group needs no more than
today's `MinWorkerBond` exactly when `C <= 125` and `R <= 166`, the range
every existing task already lives in. -/
theorem runtime_bondThreshold_le_minBond_iff (R C : Nat) :
    bondThreshold auditProbabilityBps auditFailureSlashBps marginX100 R C ≤ minWorkerBond
      ↔ C ≤ 125 ∧ R ≤ 166 := by
  rw [bondThreshold_le_iff _ _ _ _ _ _ (by decide) (by decide)]
  exact runtime_bond_inequality_iff R C

/-- A worker may serve group `(R, C)` iff its bond covers both the network
minimum and that group's threshold. -/
def EligibleBond (bond R C : Nat) : Prop :=
  minWorkerBond ≤ bond ∧
    bondThreshold auditProbabilityBps auditFailureSlashBps marginX100 R C ≤ bond

/-- **Every admitted (worker, group) edge satisfies S8 with the worker's own
bond.** A worker serving several groups needs the largest threshold among
them; each of its groups then passes. -/
theorem eligible_bond_inequality (bond R C : Nat) (h : EligibleBond bond R C) :
    BondInequality bond auditProbabilityBps auditFailureSlashBps marginX100 R C :=
  (bondThreshold_le_iff _ _ _ _ _ _ (by decide) (by decide)).mp h.2

/-- **Every group has a feasible bond threshold.** For every group there is a
finite bond that makes it eligible: the larger of the minimum and its
threshold. This says nothing about whether any worker holds that bond; see
`servable_iff`. -/
theorem eligible_exists (R C : Nat) :
    EligibleBond (max minWorkerBond
      (bondThreshold auditProbabilityBps auditFailureSlashBps marginX100 R C)) R C :=
  ⟨Nat.le_max_left _ _, Nat.le_max_right _ _⟩

/-- **Who can serve a group.**  A group has an eligible worker in a pool exactly when
some worker's bond reaches `max(MinWorkerBond, threshold)`.  `eligible_exists` only
says this number is finite; whether anyone holds it depends on the pool. -/
theorem servable_iff (bonds : List Nat) (R C : Nat) :
    (∃ b ∈ bonds, EligibleBond b R C) ↔
      ∃ b ∈ bonds, max minWorkerBond
        (bondThreshold auditProbabilityBps auditFailureSlashBps marginX100 R C) ≤ b := by
  constructor
  · rintro ⟨b, hb, h1, h2⟩; exact ⟨b, hb, Nat.max_le.mpr ⟨h1, h2⟩⟩
  · rintro ⟨b, hb, h⟩; exact ⟨b, hb, (Nat.max_le.mp h).1, (Nat.max_le.mp h).2⟩

/-- Workers holding the network minimum serve every group whose declared cost and
reward stay within today's task (`C ≤ 125`, `R ≤ 166`). -/
theorem minBond_serves_iff (R C : Nat) :
    EligibleBond minWorkerBond R C ↔ C ≤ 125 ∧ R ≤ 166 := by
  unfold EligibleBond
  rw [← runtime_bondThreshold_le_minBond_iff]
  exact ⟨fun h => h.2, fun h => ⟨Nat.le_refl _, h⟩⟩

/-- BREAK: "every group has someone who can take it" is false in general.  A pool in
which every worker holds the network minimum cannot serve a group whose declared cost
is `126`; such a group needs a worker who posts a larger bond. -/
theorem break_group_unservable_min_pool (n : Nat) :
    ¬ ∃ b ∈ List.replicate n minWorkerBond, EligibleBond b 0 126 := by
  rintro ⟨b, hb, h⟩
  rw [List.eq_of_mem_replicate hb] at h
  have := (minBond_serves_iff 0 126).mp h
  omega

/-! ### Participation: honest work pays, with release risk priced in

`ρ` (bps) bounds the probability that a group's round is released at the
epoch deadline (section 13), in which case nobody in it is paid. -/

/-- Expected honest payoff times `10_000`: paid `R` unless released. -/
def honestPayoffRel (ρ R c : Nat) : Int := (((10000 - ρ) * R : Nat) : Int) - ((10000 * c : Nat) : Int)

/-- The per-group reward floor: the least `R` with `(10^4 - ρ) * R > 10^4 * C`. -/
def rewardFloor (ρ C : Nat) : Nat := 10000 * C / (10000 - ρ) + 1

theorem rewardFloor_covers (ρ C : Nat) (hρ : ρ < 10000) :
    10000 * C < (10000 - ρ) * rewardFloor ρ C := by
  unfold rewardFloor
  have hd : 0 < 10000 - ρ := by omega
  have h1 := Nat.div_add_mod (10000 * C) (10000 - ρ)
  have h2 := Nat.mod_lt (10000 * C) hd
  rw [Nat.mul_add, Nat.mul_one]
  omega

theorem rewardFloor_least (ρ C R : Nat) (hρ : ρ < 10000) (h : 10000 * C < (10000 - ρ) * R) :
    rewardFloor ρ C ≤ R := by
  unfold rewardFloor
  have hd : 0 < 10000 - ρ := by omega
  have : 10000 * C / (10000 - ρ) < R := by
    rw [Nat.div_lt_iff_lt_mul hd]
    have := Nat.mul_comm (10000 - ρ) R
    omega
  omega

/-- **Honest work is strictly profitable** for any worker whose true cost is
at most the declared cost, once `R` clears the floor. -/
theorem honest_profitable (ρ R C c : Nat) (hc : c ≤ C)
    (hR : 10000 * C < (10000 - ρ) * R) : 0 < honestPayoffRel ρ R c := by
  unfold honestPayoffRel
  have : 10000 * c ≤ 10000 * C := Nat.mul_le_mul_left _ hc
  omega

/-- **Exact participation condition.**  Honest work in a group pays exactly when
`(1 - ρ)·R > c` (in bps): the bound on the release probability `ρ` is a real
premise, not a technicality. -/
theorem honest_profitable_iff (ρ R c : Nat) :
    0 < honestPayoffRel ρ R c ↔ 10000 * c < (10000 - ρ) * R := by
  unfold honestPayoffRel
  omega

/-- BREAK: if a participant can keep its group's round open until the deadline (for
example when finalization needs every replica), it can force a release; the honest
members of that group then bear their cost and are paid nothing, whatever the reward.
Fabrication stays unprofitable (`release_robust_fabrication_loses`); what fails is the
participation guarantee `honest_profitable`, which needs `ρ` bounded by something the
attacker does not control. -/
theorem break_forced_release_honest_loses (R c : Nat) (hc : 0 < c) :
    honestPayoffRel 10000 R c < 0 := by
  unfold honestPayoffRel
  simp
  omega

/-! ### Deterrence when rounds can be released

A world now carries two outcomes per commitment: `a i` (audited, and caught
if fabricated) and `r i` (its group's round was released at the deadline).
Any joint distribution, any correlation between audits, releases and
commitments; even a worker who controls releases. The only hypothesis is the
audit marginal `P`. Releases never cancel an audit or unlock collateral. -/

abbrev World2 := Nat × (Nat → Bool) × (Nat → Bool)

def totalWeight2 : List World2 → Nat
  | [] => 0
  | (w, _, _) :: rest => w + totalWeight2 rest

def auditWeight2 (i : Nat) : List World2 → Nat
  | [] => 0
  | (w, a, _) :: rest => (if a i then w else 0) + auditWeight2 i rest

def expect2 (f : (Nat → Bool) → (Nat → Bool) → Int) : List World2 → Int
  | [] => 0
  | (w, a, r) :: rest => (w : Int) * f a r + expect2 f rest

/-- Realised payoff with release: honest is paid `R - c` unless released
(then `-c`); a fabricator loses `K` if audited and is paid `R` only if
neither audited nor released. -/
def realizedRel (x : Commitment) (fab audited released : Bool) : Int :=
  if fab then (if audited then -(x.K : Int) else if released then 0 else (x.R : Int))
  else (if released then 0 else (x.R : Int)) - (x.c : Int)

def realizedTotalRel (σ a r : Nat → Bool) : Nat → List Commitment → Int
  | _, [] => 0
  | i, x :: xs => realizedRel x (σ i) (a i) (r i) + realizedTotalRel σ a r (i + 1) xs

theorem expect2_add (f g : (Nat → Bool) → (Nat → Bool) → Int) (Ω : List World2) :
    expect2 (fun a r => f a r + g a r) Ω = expect2 f Ω + expect2 g Ω := by
  induction Ω with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨w, a, r⟩ := hd
    simp only [expect2, ih, Int.mul_add]
    omega

theorem expect2_mono (f g : (Nat → Bool) → (Nat → Bool) → Int) (h : ∀ a r, f a r ≤ g a r)
    (Ω : List World2) : expect2 f Ω ≤ expect2 g Ω := by
  induction Ω with
  | nil => exact Int.le_refl _
  | cons hd tl ih =>
    obtain ⟨w, a, r⟩ := hd
    have := Int.mul_le_mul_of_nonneg_left (h a r) (Int.natCast_nonneg w)
    simp only [expect2]
    omega

/-- Expectation of the audit-dependent lower bound `[audited] K - c`. -/
theorem expect2_lower (K c i : Nat) (Ω : List World2) :
    expect2 (fun a _ => (if a i then (K : Int) else 0) - (c : Int)) Ω
      = (auditWeight2 i Ω : Int) * K - (totalWeight2 Ω : Int) * c := by
  induction Ω with
  | nil => simp [expect2, auditWeight2, totalWeight2]
  | cons hd tl ih =>
    obtain ⟨w, a, r⟩ := hd
    simp only [expect2, auditWeight2, totalWeight2, ih]
    cases a i <;> simp only [Bool.false_eq_true, ↓reduceIte, Int.natCast_add] <;> grind

/-- Pointwise: honest minus fabricated is at least `[audited] K - c`, in
every world, released or not. -/
theorem realizedRel_gap (x : Commitment) (a r : Bool) :
    (if a then (x.K : Int) else 0) - (x.c : Int)
      ≤ realizedRel x false a r - realizedRel x true a r := by
  unfold realizedRel
  cases a <;> cases r <;> simp <;> omega

/-- With margin above 1 and a priced group, collateral beats the true cost:
`P * K > 10^4 * c`. -/
theorem collateral_beats_cost (P m R C K c : Nat) (hm : 100 < m) (hC : 0 < C) (hc : c ≤ C)
    (hK : Sufficient P m R C K) : 10000 * c < P * K := by
  unfold Sufficient required at hK
  have hmax : C * 10000 ≤ max (C * 10000) (R * (10000 - P)) := Nat.le_max_left _ _
  have h1 : m * (C * 10000) ≤ m * max (C * 10000) (R * (10000 - P)) := Nat.mul_le_mul_left _ hmax
  have h2 : 100 * (C * 10000) < m * (C * 10000) :=
    Nat.mul_lt_mul_of_pos_right hm (Nat.mul_pos hC (by decide))
  have h3 : P * 100 * K = 100 * (P * K) := by
    rw [Nat.mul_comm P 100, Nat.mul_assoc]
  have h4 : 10000 * c ≤ C * 10000 := by rw [Nat.mul_comm]; exact Nat.mul_le_mul_right _ hc
  omega

/-- One fabricated commitment, any joint law of audits and releases:
`10^4 * (E[honest] - E[fabricated]) >= W * (P K - 10^4 c) > 0`. -/
theorem release_gap_single (P : Nat) (Ω : List World2) (i : Nat)
    (hmarg : 10000 * auditWeight2 i Ω = P * totalWeight2 Ω) (x : Commitment) :
    (totalWeight2 Ω : Int) * ((P : Int) * x.K - 10000 * x.c)
      ≤ 10000 * (expect2 (fun a r => realizedRel x false (a i) (r i)) Ω
          - expect2 (fun a r => realizedRel x true (a i) (r i)) Ω) := by
  have hmono := expect2_mono (fun a _ => (if a i then (x.K : Int) else 0) - (x.c : Int))
    (fun a r => realizedRel x false (a i) (r i)
      + -realizedRel x true (a i) (r i))
    (fun a r => by have := realizedRel_gap x (a i) (r i); omega) Ω
  rw [expect2_lower, expect2_add] at hmono
  have hneg : expect2 (fun a r => -realizedRel x true (a i) (r i)) Ω
      = -expect2 (fun a r => realizedRel x true (a i) (r i)) Ω := by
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
    have h2 : 10000 * ((totalWeight2 Ω : Int) * x.c) = (totalWeight2 Ω : Int) * (10000 * x.c) :=
      Int.mul_left_comm _ _ _
    rw [Int.mul_sub, Int.mul_sub, h1, h2]
  rw [e]
  exact Int.mul_le_mul_of_nonneg_left hmono (by decide)

/-- Group commitments are priced (`C > 0`) and well collateralised. -/
def GroupWell (P m : Nat) (x : Commitment) : Prop :=
  Sufficient P m x.R x.C x.K ∧ x.c ≤ x.C ∧ 0 < x.C

theorem realizedTotalRel_gap (P m : Nat) (hm : 100 < m) (Ω : List World2)
    (hW : 0 < totalWeight2 Ω) (hmarg : ∀ i, 10000 * auditWeight2 i Ω = P * totalWeight2 Ω)
    (σ : Nat → Bool) :
    ∀ (xs : List Commitment) (i : Nat), (∀ x ∈ xs, GroupWell P m x) →
      expect2 (fun a r => realizedTotalRel σ a r i xs) Ω
        ≤ expect2 (fun a r => realizedTotalRel allHonest a r i xs) Ω ∧
      ((∃ j, j < xs.length ∧ σ (i + j) = true) →
        expect2 (fun a r => realizedTotalRel σ a r i xs) Ω
          < expect2 (fun a r => realizedTotalRel allHonest a r i xs) Ω)
  | [], i, _ => ⟨Int.le_refl _, fun ⟨j, hj, _⟩ => by simp at hj⟩
  | x :: xs, i, hxs => by
    have hx := hxs x (List.mem_cons_self ..)
    have ih := realizedTotalRel_gap P m hm Ω hW hmarg σ xs (i + 1)
      (fun y hy => hxs y (List.mem_cons_of_mem _ hy))
    simp only [realizedTotalRel]
    rw [expect2_add (fun a r => realizedRel x (σ i) (a i) (r i))
        (fun a r => realizedTotalRel σ a r (i + 1) xs),
      expect2_add (fun a r => realizedRel x (allHonest i) (a i) (r i))
        (fun a r => realizedTotalRel allHonest a r (i + 1) xs)]
    have hgap := release_gap_single P Ω i (hmarg i) x
    have hcb := collateral_beats_cost P m x.R x.C x.K x.c hm hx.2.2 hx.2.1 hx.1
    have hpos : 0 < (totalWeight2 Ω : Int) * ((P : Int) * x.K - 10000 * x.c) := by
      apply Int.mul_pos (by exact_mod_cast hW)
      have : ((10000 * x.c : Nat) : Int) < ((P * x.K : Nat) : Int) := by exact_mod_cast hcb
      simp only [Int.natCast_mul] at this
      omega
    have hah : allHonest i = false := rfl
    rw [hah]
    by_cases hσ : σ i = true
    · rw [hσ]
      refine ⟨?_, fun _ => ?_⟩ <;> omega
    · have hf : σ i = false := by simpa using hσ
      rw [hf]
      refine ⟨by omega, fun ⟨j, hj, hjσ⟩ => ?_⟩
      cases j with
      | zero => simp [hf] at hjσ
      | succ j =>
        have := ih.2 ⟨j, by simp at hj; omega, by rw [← hjσ]; congr 1; omega⟩
        omega

/-- **Release-robust per-group deterrence.** For any multiset of priced,
well-collateralised group commitments, any non-empty set of them fabricated,
and any joint distribution of audits and round releases with audit marginal
`P`, fabrication is strictly worse in expectation than honest work. -/
theorem release_robust_fabrication_loses (P m : Nat) (hm : 100 < m) (Ω : List World2)
    (hW : 0 < totalWeight2 Ω) (hmarg : ∀ i, 10000 * auditWeight2 i Ω = P * totalWeight2 Ω)
    (σ : Nat → Bool) (xs : List Commitment) (hxs : ∀ x ∈ xs, GroupWell P m x)
    (hex : ∃ j, j < xs.length ∧ σ j = true) :
    expect2 (fun a r => realizedTotalRel σ a r 0 xs) Ω
      < expect2 (fun a r => realizedTotalRel allHonest a r 0 xs) Ω :=
  (realizedTotalRel_gap P m hm Ω hW hmarg σ xs 0 hxs).2
    (by obtain ⟨j, hj, h⟩ := hex; exact ⟨j, hj, by simpa using h⟩)

/-- A fabricated commitment earns at most `R` when not audited and loses `K`
when audited, released or not. -/
theorem realizedRel_fab_le (x : Commitment) (a r : Bool) :
    realizedRel x true a r ≤ (if a then -(x.K : Int) else (x.R : Int)) := by
  unfold realizedRel
  cases a <;> cases r <;> simp

/-- With margin above 1, `P * K > (10^4 - P) * R` for a priced group. -/
theorem collateral_beats_reward (P m R C K : Nat) (hm : 100 < m) (hC : 0 < C)
    (hK : Sufficient P m R C K) : (10000 - P) * R < P * K := by
  unfold Sufficient required at hK
  have hmax1 : C * 10000 ≤ max (C * 10000) (R * (10000 - P)) := Nat.le_max_left _ _
  have hmax2 : R * (10000 - P) ≤ max (C * 10000) (R * (10000 - P)) := Nat.le_max_right _ _
  have hpos : 0 < max (C * 10000) (R * (10000 - P)) :=
    Nat.lt_of_lt_of_le (Nat.mul_pos hC (by decide)) hmax1
  have h2 : 100 * max (C * 10000) (R * (10000 - P)) < m * max (C * 10000) (R * (10000 - P)) :=
    Nat.mul_lt_mul_of_pos_right hm hpos
  have h3 : P * 100 * K = 100 * (P * K) := by
    rw [Nat.mul_comm P 100, Nat.mul_assoc]
  have h4 : (10000 - P) * R = R * (10000 - P) := Nat.mul_comm _ _
  omega

theorem expect2_fab_bound (x : Commitment) (i : Nat) (Ω : List World2) :
    expect2 (fun a r => realizedRel x true (a i) (r i)) Ω
      ≤ ((totalWeight2 Ω : Int) - auditWeight2 i Ω) * x.R - (auditWeight2 i Ω : Int) * x.K := by
  induction Ω with
  | nil => simp [expect2, totalWeight2, auditWeight2]
  | cons hd tl ih =>
    obtain ⟨w, a, r⟩ := hd
    have hb := realizedRel_fab_le x (a i) (r i)
    have hw := Int.mul_le_mul_of_nonneg_left hb (Int.natCast_nonneg w)
    simp only [expect2, totalWeight2, auditWeight2]
    cases ha : a i <;> simp only [ha, Bool.false_eq_true, ↓reduceIte, Int.natCast_add] at hw ⊢ <;>
      grind

/-- **Fabrication loses money outright**, whatever the release law: a
fabricated, priced group commitment has negative expected payoff, so it is
worse than abstaining as well as worse than honest work. -/
theorem release_fabrication_negative (P m : Nat) (hP : P ≤ 10000) (hm : 100 < m)
    (Ω : List World2) (hW : 0 < totalWeight2 Ω) (i : Nat)
    (hmarg : 10000 * auditWeight2 i Ω = P * totalWeight2 Ω) (x : Commitment)
    (hx : GroupWell P m x) :
    expect2 (fun a r => realizedRel x true (a i) (r i)) Ω < 0 := by
  have hb := expect2_fab_bound x i Ω
  have hcb := collateral_beats_reward P m x.R x.C x.K hm hx.2.2 hx.1
  have hmI : 10000 * (auditWeight2 i Ω : Int) = (P : Int) * (totalWeight2 Ω : Int) := by
    have := congrArg (fun n : Nat => (n : Int)) hmarg
    simpa [Int.natCast_mul] using this
  have hcbI : (10000 - (P : Int)) * x.R < (P : Int) * x.K := by
    have : (((10000 - P) * x.R : Nat) : Int) < ((P * x.K : Nat) : Int) := by exact_mod_cast hcb
    simpa [Int.natCast_mul, Int.natCast_sub hP] using this
  have hWI : (0 : Int) < totalWeight2 Ω := by exact_mod_cast hW
  have key : 10000 * (((totalWeight2 Ω : Int) - auditWeight2 i Ω) * x.R
      - (auditWeight2 i Ω : Int) * x.K)
      = (totalWeight2 Ω : Int) * ((10000 - (P : Int)) * x.R - (P : Int) * x.K) := by
    grind
  have hneg : (totalWeight2 Ω : Int) * ((10000 - (P : Int)) * x.R - (P : Int) * x.K) < 0 :=
    Int.mul_neg_of_pos_of_neg hWI (by omega)
  omega

open FlchainFormal.Collateral

/-! ## 13. Fix 3: the epoch barrier with a deadline release

Rule. Each epoch has a deadline `D` (a block height). A group's round is
`open` until it is `finalized` (contribution loop completed and settled) or
`released`. Any account may crank after the deadline; a crank turns every
still-open group into `released` and touches nothing else. The barrier
completes when no group is open. A released group keeps its parameters and
pays no reward; its commitments' audits and collateral run as usual (the
release changes the status of the round, not of any commitment).

Assumption (paper, not formalised here): the chain keeps producing blocks
and at least one crank is included after `D`. -/

inductive GStatus where
  | isOpen
  | finalized
  | released
  deriving DecidableEq, Repr

/-- The deadline crank at block `t`. -/
def crank (D t : Nat) (s : Nat → GStatus) : Nat → GStatus :=
  fun g => if D < t ∧ s g = .isOpen then .released else s g

/-- A group finishing its round. Only an open round can finalize. -/
def finalizeG (g : Nat) (s : Nat → GStatus) : Nat → GStatus :=
  fun h => if h = g ∧ s h = .isOpen then .finalized else s h

/-- The barrier is complete: no group below `G` is still open. -/
def BarrierComplete (G : Nat) (s : Nat → GStatus) : Prop := ∀ g, g < G → s g ≠ .isOpen

theorem crank_before_deadline (D t : Nat) (s : Nat → GStatus) (ht : t ≤ D) :
    crank D t s = s := by
  funext g
  simp only [crank]
  have : ¬ (D < t ∧ s g = .isOpen) := fun h => by omega
  simp [this]

/-- **Deterministic liveness.** One crank after the deadline completes the
barrier, for every number of groups `G` and every prior state. -/
theorem crank_after_deadline_complete (D t G : Nat) (s : Nat → GStatus) (ht : D < t) :
    BarrierComplete G (crank D t s) := by
  intro g _ h
  simp only [crank] at h
  by_cases ho : s g = .isOpen
  · simp [ht, ho] at h
  · simp [ho] at h

/-- A crank never undoes a finished round. -/
theorem crank_preserves_finalized (D t : Nat) (s : Nat → GStatus) (g : Nat)
    (h : s g = .finalized) : crank D t s g = .finalized := by
  simp [crank, h]

/-- A crank releases only rounds that were open, and only after the
deadline. -/
theorem crank_released_only_open (D t : Nat) (s : Nat → GStatus) (g : Nat)
    (h : crank D t s g = .released) :
    s g = .released ∨ (s g = .isOpen ∧ D < t) := by
  simp only [crank] at h
  by_cases hc : D < t ∧ s g = .isOpen
  · exact Or.inr ⟨hc.2, hc.1⟩
  · simp [hc] at h
    exact Or.inl h

/-- **Isolation.** The new status of group `g` depends only on its own old
status: a slow or failing group cannot change any other group's outcome. -/
theorem crank_local (D t : Nat) (s s' : Nat → GStatus) (g : Nat) (h : s g = s' g) :
    crank D t s g = crank D t s' g := by
  simp [crank, h]

/-- The steps that can happen during an epoch, in any order. -/
inductive EStep where
  | fin (g : Nat)
  | crk (t : Nat)

def applyStep (D : Nat) (s : Nat → GStatus) : EStep → Nat → GStatus
  | .fin g => finalizeG g s
  | .crk t => crank D t s

def runSteps (D : Nat) (s : Nat → GStatus) : List EStep → Nat → GStatus
  | [] => s
  | e :: es => runSteps D (applyStep D s e) es

theorem applyStep_not_open (D : Nat) (s : Nat → GStatus) (e : EStep) (g : Nat)
    (h : s g ≠ .isOpen) : applyStep D s e g = s g := by
  cases e with
  | fin g' => simp [applyStep, finalizeG, h]
  | crk t => simp [applyStep, crank, h]

/-- **Terminal states are final.** Once a round is finalized or released, no
later step in the epoch changes it. -/
theorem runSteps_terminal (D : Nat) (g : Nat) :
    ∀ (es : List EStep) (s : Nat → GStatus), s g ≠ .isOpen → runSteps D s es g = s g
  | [], _, _ => rfl
  | e :: es, s, h => by
    simp only [runSteps]
    have h1 := applyStep_not_open D s e g h
    rw [runSteps_terminal D g es (applyStep D s e) (by rw [h1]; exact h), h1]

theorem complete_stable (D G : Nat) :
    ∀ (es : List EStep) (s : Nat → GStatus), BarrierComplete G s →
      BarrierComplete G (runSteps D s es) := by
  intro es s h g hg
  rw [runSteps_terminal D g es s (h g hg)]
  exact h g hg

/-- **Liveness for any schedule.** Whatever the order of finalizations and
cranks, if some crank is at a block after the deadline the barrier is
complete at the end. -/
theorem runSteps_complete (D G : Nat) :
    ∀ (es : List EStep) (s : Nat → GStatus), (∃ t, D < t ∧ EStep.crk t ∈ es) →
      BarrierComplete G (runSteps D s es)
  | [], _, ⟨_, _, h⟩ => by simp at h
  | e :: es, s, ⟨t, ht, hm⟩ => by
    simp only [runSteps]
    rcases List.mem_cons.mp hm with he | hin
    · subst he
      exact complete_stable D G es _ (crank_after_deadline_complete D t G s ht)
    · exact runSteps_complete D G es (applyStep D s e) ⟨t, ht, hin⟩

/-! ### What the epoch writes

`mergeEpoch` folds in exactly the jobs of finalized groups. Released (and
open) groups keep their parameters; finalized groups get their own run,
started from the epoch's state, whatever happened to the others. -/

section Merge

variable {α β δ : Type}

def mergeEpoch (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α) (s : Nat → GStatus)
    (js : List (Nat × δ)) : Nat → α :=
  trainAll step b θ (js.filter (fun j => s j.1 = .finalized))

theorem mergeEpoch_not_finalized (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α)
    (s : Nat → GStatus) (js : List (Nat × δ)) (g : Nat) (h : s g ≠ .finalized) :
    mergeEpoch step b θ s js g = θ g := by
  apply trainAll_not_mem
  intro hm
  obtain ⟨j, hj, e⟩ := List.mem_map.mp hm
  have := (List.mem_filter.mp hj).2
  simp only [decide_eq_true_eq] at this
  rw [e] at this
  exact h this

theorem mergeEpoch_finalized (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α)
    (s : Nat → GStatus) (js : List (Nat × δ)) (hnd : (js.map Prod.fst).Nodup) (g : Nat) (d : δ)
    (hj : (g, d) ∈ js) (h : s g = .finalized) :
    mergeEpoch step b θ s js g = step g b (θ g) d := by
  apply trainAll_mem
  · exact List.Nodup.sublist (List.Sublist.map _ (List.filter_sublist)) hnd
  · exact List.mem_filter.mpr ⟨hj, by simp [h]⟩

end Merge

/-! ### Across epochs: what the deadline release carries forward

`complete_epoch_barrier` in the aggregation pallet hands the shards with a finalized
round (`progress`) forward as the next epoch's expectation set, and the spec-45
dead-shard release drops a closed shard from the current expectation set.  The model
below does the same with the deadline release: an epoch may advance once no expected
group is open; the finalized groups' runs are written and those groups are expected
next epoch; a released group writes nothing and is not expected next epoch (it
re-registers if it opens a round there). -/

/-- The barrier may advance: no expected group is still open. -/
def CanAdvance (E : List Nat) (s : Nat → GStatus) : Prop := ∀ g ∈ E, s g ≠ .isOpen

/-- The next epoch's expectation set: the expected groups that finalized. -/
def nextExpected (E : List Nat) (s : Nat → GStatus) : List Nat :=
  E.filter (fun g => s g = .finalized)

theorem mem_nextExpected (E : List Nat) (s : Nat → GStatus) (g : Nat) :
    g ∈ nextExpected E s ↔ g ∈ E ∧ s g = .finalized := by
  simp [nextExpected]

/-- A released group is not expected next epoch, so it cannot hold the next barrier
unless it opens a new round there. -/
theorem released_not_carried (E : List Nat) (s : Nat → GStatus) (g : Nat)
    (h : s g = .released) : g ∉ nextExpected E s := by
  rw [mem_nextExpected]; intro ⟨_, hf⟩; rw [h] at hf; cases hf

/-- After a crank past the deadline the epoch may advance, whatever the expected set. -/
theorem crank_can_advance (D t : Nat) (E : List Nat) (s : Nat → GStatus) (ht : D < t) :
    CanAdvance E (crank D t s) := by
  intro g _ h
  simp only [crank] at h
  by_cases ho : s g = .isOpen
  · simp [ht, ho] at h
  · simp [ho] at h

/-- **Reading 1 of invariant 3 holds.**  "The epoch advances only once every expected
group has a terminal answer": with the release rule no epoch ever advances while an
expected group is open (`CanAdvance`), and a terminal answer is never undone
(`runSteps_terminal`). -/
theorem advance_needs_terminal (E : List Nat) (s : Nat → GStatus) (h : CanAdvance E s)
    (g : Nat) (hg : g ∈ E) : s g = .finalized ∨ s g = .released := by
  have := h g hg
  cases hs : s g with
  | isOpen => exact absurd hs this
  | finalized => exact Or.inl rfl
  | released => exact Or.inr rfl

/-- BREAK, **reading 2 of invariant 3 fails.**  "The epoch advances only once every
expected group has finalized": a crank past the deadline lets an epoch advance with an
expected group that never finalized.  Whether invariant 3 means reading 1 or reading 2
is the ADR decision; the model proves what each reading gives. -/
theorem break_release_advances_unfinalized :
    CanAdvance [0] (crank 0 1 fun _ => .isOpen) ∧
      crank 0 1 (fun _ => .isOpen) 0 ≠ .finalized := by
  refine ⟨crank_can_advance 0 1 [0] _ (by decide), ?_⟩
  simp [crank]

section Epochs
variable {α β δ : Type}

/-- One epoch's record: final round statuses and the jobs filed. -/
structure EpochRec (δ : Type) where
  s : Nat → GStatus
  js : List (Nat × δ)

/-- Run several epochs, writing each epoch's finalized jobs. -/
def runEpochs (step : Nat → β → α → δ → α) (b : β) : (Nat → α) → List (EpochRec δ) → Nat → α
  | θ, [] => θ
  | θ, e :: es => runEpochs step b (mergeEpoch step b θ e.s e.js) es

/-- **No update without finalization, over any number of epochs.**  A group that did
not finalize in any epoch (open or released every time) ends with the parameters it
started with: a released round never brings its update into the aggregate. -/
theorem runEpochs_untouched (step : Nat → β → α → δ → α) (b : β) (g : Nat) :
    ∀ (es : List (EpochRec δ)) (θ : Nat → α), (∀ e ∈ es, e.s g ≠ .finalized) →
      runEpochs step b θ es g = θ g
  | [], _, _ => rfl
  | e :: es, θ, h => by
    simp only [runEpochs]
    rw [runEpochs_untouched step b g es _ (fun e' he' => h e' (by simp [he'])),
      mergeEpoch_not_finalized step b θ e.s e.js g (h e (by simp))]

/-- A group released in one epoch keeps its parameters through that epoch, so its next
run starts from the last finalized state. -/
theorem released_epoch_keeps (step : Nat → β → α → δ → α) (b : β) (θ : Nat → α)
    (e : EpochRec δ) (g : Nat) (h : e.s g = .released) :
    mergeEpoch step b θ e.s e.js g = θ g :=
  mergeEpoch_not_finalized step b θ e.s e.js g (by rw [h]; decide)

end Epochs

/-! ### A crank with bounded work per block

`crank` touches every group, `O(G)` work in one extrinsic.  `crankRange` releases only
the open groups in `[lo, hi)`; running it on consecutive ranges of `B` groups completes
the barrier after `⌈G/B⌉` cranks, each touching at most `B` groups. -/

def crankRange (D t lo hi : Nat) (s : Nat → GStatus) : Nat → GStatus :=
  fun g => if lo ≤ g ∧ g < hi ∧ D < t ∧ s g = .isOpen then .released else s g

/-- A range crank changes only groups inside its range, and only open ones. -/
theorem crankRange_touches (D t lo hi : Nat) (s : Nat → GStatus) (g : Nat)
    (h : crankRange D t lo hi s g ≠ s g) : lo ≤ g ∧ g < hi ∧ s g = .isOpen := by
  simp only [crankRange] at h
  by_cases hc : lo ≤ g ∧ g < hi ∧ D < t ∧ s g = .isOpen
  · exact ⟨hc.1, hc.2.1, hc.2.2.2⟩
  · simp [hc] at h

/-- `n` range cranks of width `B`, covering groups `[0, n·B)`. -/
def crankBatches (D t B : Nat) : Nat → (Nat → GStatus) → Nat → GStatus
  | 0, s => s
  | n + 1, s => crankRange D t (n * B) ((n + 1) * B) (crankBatches D t B n s)

theorem crankRange_not_open (D t lo hi : Nat) (s : Nat → GStatus) (g : Nat)
    (h : s g ≠ .isOpen) : crankRange D t lo hi s g ≠ .isOpen := by
  simp [crankRange, h]

theorem crankBatches_cover (D t B : Nat) (ht : D < t) :
    ∀ n (s : Nat → GStatus) g, g < n * B → crankBatches D t B n s g ≠ .isOpen
  | 0, s, g, hg => by simp at hg
  | n + 1, s, g, hg => by
    simp only [crankBatches]
    by_cases hlo : g < n * B
    · exact crankRange_not_open D t _ _ _ g (crankBatches_cover D t B ht n s g hlo)
    · have hin : n * B ≤ g ∧ g < (n + 1) * B := ⟨by omega, hg⟩
      intro hopen
      simp only [crankRange] at hopen
      by_cases ho : crankBatches D t B n s g = .isOpen
      · simp [hin.1, hin.2, ht, ho] at hopen
      · simp [ho] at hopen

/-- **Liveness with bounded work.**  After the deadline, `n` range cranks of width `B`
with `G ≤ n·B` complete the barrier; each touched at most `B` groups
(`crankRange_touches`). -/
theorem crankBatches_complete (D t B n G : Nat) (s : Nat → GStatus) (ht : D < t)
    (hG : G ≤ n * B) : BarrierComplete G (crankBatches D t B n s) :=
  fun g hg => crankBatches_cover D t B ht n s g (by omega)

/-- Range cranks never undo a finalized round. -/
theorem crankBatches_preserves_finalized (D t B : Nat) (g : Nat) :
    ∀ n (s : Nat → GStatus), s g = .finalized → crankBatches D t B n s g = .finalized
  | 0, _, h => h
  | n + 1, s, h => by
    simp only [crankBatches, crankRange]
    rw [crankBatches_preserves_finalized D t B g n s h]
    simp

/-! ### Progress does not shrink with the number of groups

Reuse `World` with `a g = true` meaning "group `g` was released this
epoch". The only hypothesis is a per-group bound `p` (bps) on the release
probability; groups may be arbitrarily correlated. -/

def countTrue (r : Nat → Bool) : Nat → Nat
  | 0 => 0
  | n + 1 => countTrue r n + (if r n then 1 else 0)

def sumAW (Ω : List World) : Nat → Nat
  | 0 => 0
  | n + 1 => sumAW Ω n + auditWeight n Ω

theorem countTrue_le (r : Nat → Bool) : ∀ G, countTrue r G ≤ G
  | 0 => Nat.le_refl _
  | n + 1 => by
    have := countTrue_le r n
    simp only [countTrue]
    split <;> omega

theorem sumAW_nil : ∀ G, sumAW [] G = 0
  | 0 => rfl
  | n + 1 => by simp [sumAW, auditWeight, sumAW_nil n]

theorem sumAW_cons (w : Nat) (r : Nat → Bool) (rest : List World) :
    ∀ G, sumAW ((w, r) :: rest) G = w * countTrue r G + sumAW rest G
  | 0 => by simp [sumAW, countTrue]
  | n + 1 => by
    simp only [sumAW, countTrue, auditWeight, sumAW_cons w r rest n, Nat.mul_add]
    cases r n <;> simp <;> omega

/-- Expected number of released groups = sum of per-group release weights
(linearity of expectation; no independence). -/
theorem expect_countTrue (G : Nat) :
    ∀ Ω : List World, expect (fun r => (countTrue r G : Int)) Ω = (sumAW Ω G : Int)
  | [] => by simp [expect, sumAW_nil]
  | (w, r) :: rest => by
    simp only [expect, expect_countTrue G rest, sumAW_cons, Int.natCast_add, Int.natCast_mul]

theorem sumAW_le (Ω : List World) (p : Nat) :
    ∀ G, (∀ g, g < G → 10000 * auditWeight g Ω ≤ p * totalWeight Ω) →
      10000 * sumAW Ω G ≤ G * (p * totalWeight Ω)
  | 0, _ => by simp [sumAW]
  | n + 1, h => by
    have ih := sumAW_le Ω p n (fun g hg => h g (by omega))
    have hn := h n (by omega)
    show 10000 * (sumAW Ω n + auditWeight n Ω) ≤ (n + 1) * (p * totalWeight Ω)
    rw [Nat.mul_add, Nat.add_mul, Nat.one_mul]
    omega

theorem expect_const_sub (G : Nat) :
    ∀ Ω : List World, expect (fun r => (G : Int) - (countTrue r G : Int)) Ω
      = (G : Int) * (totalWeight Ω : Int) - expect (fun r => (countTrue r G : Int)) Ω
  | [] => by simp [expect, totalWeight]
  | (w, r) :: rest => by
    simp only [expect, totalWeight, expect_const_sub G rest, Int.natCast_add, Int.mul_sub,
      Int.mul_add]
    have : (w : Int) * G = (G : Int) * w := Int.mul_comm _ _
    omega

/-- **Expected progress is a fixed fraction, for any number of groups.**
If each group's round is released with probability at most `p` (bps),
then the expected number of groups whose update lands this epoch is at
least `(1 - p) * G`. `p` is an input, not derived. The same quantity
without release is `G` times the on-time probability
(`expected_landed_no_release`), which shrinks with `G`
(`barrier_sixty_four`: 52 % for 64 groups at 1 % each). The probability that
every group lands is the same under both rules
(`all_land_unchanged_by_release`). -/
theorem expected_finalized_ge (G p : Nat) (Ω : List World)
    (h : ∀ g, g < G → 10000 * auditWeight g Ω ≤ p * totalWeight Ω) :
    ((10000 - (p : Int)) * G) * (totalWeight Ω : Int)
      ≤ 10000 * expect (fun r => (G : Int) - (countTrue r G : Int)) Ω := by
  rw [expect_const_sub, expect_countTrue]
  have hs := sumAW_le Ω p G h
  have hsI : 10000 * (sumAW Ω G : Int) ≤ (G : Int) * ((p : Int) * totalWeight Ω) := by
    have : ((10000 * sumAW Ω G : Nat) : Int) ≤ ((G * (p * totalWeight Ω) : Nat) : Int) := by
      exact_mod_cast hs
    simpa [Int.natCast_mul] using this
  have e1 : ((10000 - (p : Int)) * G) * (totalWeight Ω : Int)
      = 10000 * ((G : Int) * totalWeight Ω) - (G : Int) * ((p : Int) * totalWeight Ω) := by
    rw [Int.sub_mul, Int.sub_mul, Int.mul_assoc, Int.mul_assoc, Int.mul_left_comm (p : Int)]
  rw [e1, Int.mul_sub]
  omega

/-- Number of groups that land this epoch without a release rule: all `G` when no
group is stuck, none otherwise (the barrier holds every group's update). -/
def landedNoRelease (G : Nat) (a : Nat → Bool) : Int := if anyStuck a G then 0 else G

/-- **Same yardstick for both rules.**  Without release, the expected number of groups
that land this epoch is `G` times the probability that no group is stuck, so the
expected landed fraction equals the on-time probability (about 52 % for 64 groups
at 1 % each, `barrier_sixty_four_groups_one_percent`).  With release it is at least
`(1 - p)·G` (`expected_finalized_ge`). -/
theorem expected_landed_no_release (G : Nat) :
    ∀ Ω : List World, expect (landedNoRelease G) Ω =
      (G : Int) * ((totalWeight Ω : Int) - (stallWeight G Ω : Int))
  | [] => by simp [expect, totalWeight, stallWeight]
  | (w, a) :: rest => by
    simp only [expect, totalWeight, stallWeight, expected_landed_no_release G rest,
      landedNoRelease, Int.natCast_add]
    cases anyStuck a G <;> simp <;> grind

/-- The probability that every group lands is the same with or without the release
rule: a release lands nothing, so it does not turn a stuck group into a landed one.
What release changes is that the other groups still land. -/
theorem all_land_unchanged_by_release (D t G : Nat) (s : Nat → GStatus) :
    (∀ g, g < G → crank D t s g = .finalized) ↔ (∀ g, g < G → s g = .finalized) := by
  constructor
  · intro h g hg
    have := h g hg
    simp only [crank] at this
    by_cases hc : D < t ∧ s g = .isOpen
    · simp [hc] at this
    · simp [hc] at this; exact this
  · intro h g hg
    exact crank_preserves_finalized D t s g (h g hg)

/-! ## 14. The stall penalty (ADR 0090)

Decision (ADR 0090): invariant 3 means "the epoch advances only with no expected
group open" (`advance_needs_terminal`), and a released round is settled with a
penalty on whoever stalled it, so that a forced release
(`break_forced_release_honest_loses`) no longer costs the honest members.

Rule. Every step a group's round waits on is an on-chain message with a deadline
before `D` (worker commitment and reveal, leader proposal and openings). A message
is owed only once the messages it depends on are on chain, so a leader is never
blamed for a worker's missing reveal. A member of the round *kept* its obligations
when every message it owed was included in time; otherwise it *stalled*. The round finalizes only when every member kept
(the worst case of section 13: finalization needs every replica). When the
round is released, each staller is slashed `π`; each keeper is paid `κ` out of
the slashed amount; the rest goes to the treasury, never to a member of the group.

Attribution is not proved; it is the hypothesis that a member who sends its
messages in time has them included before `D` (chain liveness and no censorship
over the round's window). Theorems below take a member's flag as given; the
counterexample `break_missed_inclusion_slashed` shows what that hypothesis buys,
and `honest_payoff_with_miss_iff` prices its failure. A group is a list of
flags, `true` for a keeper; coalitions are lists of the flags they control. -/

/-- Members of a round that stalled it. -/
def stallers (L : List Bool) : Nat := L.count false

/-- Members of a round that kept every obligation. -/
def keepers (L : List Bool) : Nat := L.count true

theorem keepers_add_stallers : ∀ L : List Bool, keepers L + stallers L = L.length
  | [] => by simp [keepers, stallers]
  | b :: L => by
      have ih := keepers_add_stallers L
      unfold keepers stallers at *
      cases b <;> simp <;> omega

/-- What the treasury keeps from a released round: slashed minus paid to keepers. -/
def treasuryTake (κ π : Nat) (L : List Bool) : Int :=
  ((stallers L * π : Nat) : Int) - ((keepers L * κ : Nat) : Int)

/-- **The slashed amount pays every keeper.**  With `(n - 1)·κ ≤ π` for a round of
`n` members, a released round (at least one staller) never pays out more than it
slashes, whatever the number of stallers. -/
theorem treasury_nonneg (κ π : Nat) (L : List Bool) (hπ : (L.length - 1) * κ ≤ π)
    (hs : 0 < stallers L) : 0 ≤ treasuryTake κ π L := by
  unfold treasuryTake
  have hsum := keepers_add_stallers L
  have hk : keepers L ≤ L.length - 1 := by omega
  have h1 : keepers L * κ ≤ (L.length - 1) * κ := Nat.mul_le_mul_right κ hk
  have h2 : π ≤ stallers L * π := Nat.le_mul_of_pos_left π hs
  omega

/-- A member's pay from the round: a keeper gets `R` if the round finalized and
`κ` if it was released; a staller is slashed `π`. -/
def memberPay (R κ π : Nat) (L : List Bool) (kept : Bool) : Int :=
  if kept then (if stallers L = 0 then (R : Int) else (κ : Int)) else -(π : Int)

/-- **Honest members never lose.**  A member that kept its obligations and whose
true cost `c` is at most both `R` and `κ` ends every round, finalized or released,
with a payoff of at least `0`, whatever the other members do. Contrast
`break_forced_release_honest_loses`. -/
theorem keeper_never_loses (R κ π c : Nat) (L : List Bool) (hR : c ≤ R) (hκ : c ≤ κ) :
    (c : Int) ≤ memberPay R κ π L true := by
  show (c : Int) ≤ (if stallers L = 0 then (R : Int) else (κ : Int))
  split <;> omega

/-- With `κ = R` a keeper is paid exactly as if the round had finalized: a release
caused by someone else does not change an honest member's pay at all. -/
theorem keeper_pay_release_invisible (R π : Nat) (L : List Bool) :
    memberPay R R π L true = R := by
  simp [memberPay]

/-- Expected keeper pay times `10_000` when the round is released with probability
`ρ` (bps). -/
def honestPayoffPen (ρ R κ c : Nat) : Int :=
  (((10000 - ρ) * R + ρ * κ : Nat) : Int) - ((10000 * c : Nat) : Int)

/-- **Participation no longer depends on `ρ`.**  Under the penalty, honest work is
never worse than staying out for any release probability, including a release the
attacker forces (`ρ = 10000`); compare `honest_profitable_iff`, which needed
`(1 - ρ)·R > c`. -/
theorem honest_payoff_pen_nonneg (ρ R κ c : Nat) (hρ : ρ ≤ 10000) (hR : c ≤ R)
    (hκ : c ≤ κ) : 0 ≤ honestPayoffPen ρ R κ c := by
  unfold honestPayoffPen
  have h1 := Nat.mul_le_mul_left (10000 - ρ) hR
  have h2 := Nat.mul_le_mul_left ρ hκ
  have h3 : (10000 - ρ) * c + ρ * c = 10000 * c := by
    rw [← Nat.add_mul]; congr 1; omega
  omega

/-- ... and strictly profitable whenever `c < R` and releases are not certain. -/
theorem honest_payoff_pen_pos (ρ R κ c : Nat) (hρ : ρ < 10000) (hR : c < R)
    (hκ : c ≤ κ) : 0 < honestPayoffPen ρ R κ c := by
  unfold honestPayoffPen
  have h1 := Nat.mul_lt_mul_of_pos_left hR (by omega : 0 < 10000 - ρ)
  have h2 := Nat.mul_le_mul_left ρ hκ
  have h3 : (10000 - ρ) * c + ρ * c = 10000 * c := by
    rw [← Nat.add_mul]; congr 1; omega
  omega

/-- **Stalling does not pay.**  A staller saves its cost and may gain `g` from the
release outside the protocol (griefing a competitor, for instance); it loses `π`.
If outside gains are bounded by `G < π` (an assumption: `G` is a parameter the
protocol must pick), stalling is strictly worse than keeping. -/
theorem stall_unprofitable (R c π g G : Nat) (hg : g ≤ G) (hπ : G < π) (hc : c ≤ R) :
    (g : Int) - π < (R : Int) - c := by
  omega

/-- A coalition's payoff when it stalls the round: its keepers are paid `κ` and
bear their cost, its stallers are slashed, and it gains `g` outside the protocol. -/
def coalitionStall (κ π c g : Nat) (K : List Bool) : Int :=
  ((keepers K * κ : Nat) : Int) - ((keepers K * c : Nat) : Int) -
    ((stallers K * π : Nat) : Int) + g

/-- The same coalition's payoff when every member keeps and the round finalizes. -/
def coalitionFinal (R c : Nat) (K : List Bool) : Int :=
  ((K.length * R : Nat) : Int) - ((K.length * c : Nat) : Int)

/-- **No coalition profits from stalling, even by paying itself.**  A coalition
holding several seats in one group cannot recover its penalty through the
compensation paid to its own keeper seats, because `κ ≤ R`: whatever split of
keepers and stallers it picks (at least one staller), it does strictly worse
than letting the round finalize, as long as outside gains stay below `π`. -/
theorem coalition_stall_loses (R κ π c g G : Nat) (K : List Bool) (hs : 0 < stallers K)
    (hκ : κ ≤ R) (hc : c ≤ R) (hg : g ≤ G) (hπ : G < π) :
    coalitionStall κ π c g K < coalitionFinal R c K := by
  unfold coalitionStall coalitionFinal
  have hsum := keepers_add_stallers K
  have e1 : K.length * R = keepers K * R + stallers K * R := by
    rw [← hsum, Nat.add_mul]
  have e2 : K.length * c = keepers K * c + stallers K * c := by
    rw [← hsum, Nat.add_mul]
  have h1 : keepers K * κ ≤ keepers K * R := Nat.mul_le_mul_left _ hκ
  have h2 : stallers K * c ≤ stallers K * R := Nat.mul_le_mul_left _ hc
  have h3 : π ≤ stallers K * π := Nat.le_mul_of_pos_left π hs
  omega

/-- The penalty for a round of `n` members with keeper compensation `R` and outside
gain bound `G`. -/
def stallPenalty (n R G : Nat) : Nat := max (G + 1) ((n - 1) * R)

/-- `stallPenalty` meets both requirements: it pays every keeper in full
(`treasury_nonneg` with `κ = R`) and exceeds the outside-gain bound. -/
theorem stallPenalty_works (R G : Nat) (L : List Bool) (hs : 0 < stallers L) :
    0 ≤ treasuryTake R (stallPenalty L.length R G) L ∧ G < stallPenalty L.length R G := by
  refine ⟨treasury_nonneg R _ L (Nat.le_max_right _ _) hs, ?_⟩
  have := Nat.le_max_left (G + 1) ((L.length - 1) * R)
  unfold stallPenalty; omega

/-- The per-round check: the bond meets the fabrication threshold and covers one
round's penalty. This alone is **not** enough when a worker serves several rounds at
once (`break_unreserved_admission`); admission must also reserve the penalty
(`StallReserved`, `admit_reserves`). -/
def EligibleBondStall (bond R C π : Nat) : Prop := EligibleBond bond R C ∧ π ≤ bond

theorem eligibleStall_exists (R C π : Nat) :
    EligibleBondStall (max (max minWorkerBond
      (bondThreshold auditProbabilityBps auditFailureSlashBps marginX100 R C)) π) R C π := by
  refine ⟨⟨?_, ?_⟩, Nat.le_max_right _ _⟩
  · exact Nat.le_trans (Nat.le_max_left _ _) (Nat.le_max_left _ _)
  · exact Nat.le_trans (Nat.le_max_right _ _) (Nat.le_max_left _ _)

/-- BREAK: the per-round check lets one bond back many concurrent rounds. With five
members, `R = C = 100` and `G = 0`, the penalty is `400` and a bond of `15_000` passes
`EligibleBondStall` for each of `38` rounds, yet stalling all of them owes `15_200`,
more than the bond: the penalties cannot all be collected and the keepers of some
rounds go unpaid. -/
theorem break_unreserved_admission :
    EligibleBondStall 15000 100 100 (stallPenalty 5 100 0) ∧
      15000 < 38 * stallPenalty 5 100 0 := by
  refine ⟨⟨⟨by decide, ?_⟩, by decide⟩, by decide⟩
  exact (runtime_bondThreshold_le_minBond_iff 100 100).mpr ⟨by decide, by decide⟩

/-- A worker's books: `L0` is what its bond already backs (for example per-commitment
collateral), and each open round it serves is a pair of its reserved penalty and
whether the worker stalled it. -/
def reservedTotal : List (Nat × Bool) → Nat
  | [] => 0
  | r :: rs => r.1 + reservedTotal rs

/-- What the stalled rounds demand from the bond. -/
def stalledDemand : List (Nat × Bool) → Nat
  | [] => 0
  | r :: rs => (if r.2 then r.1 else 0) + stalledDemand rs

/-- The reservation invariant: everything the bond backs fits in it. -/
def StallReserved (bond L0 : Nat) (rs : List (Nat × Bool)) : Prop :=
  L0 + reservedTotal rs ≤ bond

theorem stalledDemand_le_reserved : ∀ rs : List (Nat × Bool), stalledDemand rs ≤ reservedTotal rs
  | [] => by simp [stalledDemand, reservedTotal]
  | r :: rs => by
      have ih := stalledDemand_le_reserved rs
      simp only [stalledDemand, reservedTotal]
      split <;> omega

/-- **Admission reserves the penalty.**  A worker is admitted to one more round only
if its bond still covers what it already backs plus that round's penalty; the
invariant then holds for the new books, whatever the stall flag turns out to be. -/
theorem admit_reserves (bond L0 π : Nat) (b : Bool) (rs : List (Nat × Bool))
    (hadmit : L0 + reservedTotal rs + π ≤ bond) : StallReserved bond L0 ((π, b) :: rs) := by
  unfold StallReserved reservedTotal
  omega

/-- Closing a round (finalized, or released and settled) frees its reservation. -/
theorem close_frees (bond L0 : Nat) (r : Nat × Bool) (rs : List (Nat × Bool))
    (h : StallReserved bond L0 (r :: rs)) : StallReserved bond L0 rs := by
  unfold StallReserved at *
  simp only [reservedTotal] at h
  omega

/-- **Every penalty is collectable in full.**  Under the reservation invariant, a worker
that stalls any subset of its open rounds owes no more than its bond holds after what
it already backs: each stalled round's penalty is collected in full, so the keepers of
every such round are paid (`treasury_nonneg` applies round by round). -/
theorem reserved_stalls_collectable (bond L0 : Nat) (rs : List (Nat × Bool))
    (h : StallReserved bond L0 rs) : L0 + stalledDemand rs ≤ bond := by
  have := stalledDemand_le_reserved rs
  unfold StallReserved at h
  omega

/-- The reservation caps how many rounds one bond can back: with every penalty at least
`π`, a worker holds at most `(bond - L0) / π` open rounds. -/
theorem reserved_round_count (bond π : Nat) : ∀ (rs : List (Nat × Bool)) (L0 : Nat),
    (∀ r ∈ rs, π ≤ r.1) → L0 + reservedTotal rs ≤ bond → L0 + rs.length * π ≤ bond
  | [], L0, _, h => by simpa [reservedTotal] using h
  | r :: rs, L0, hπ, h => by
      have h1 := hπ r (by simp)
      simp only [reservedTotal] at h
      have := reserved_round_count bond π rs (L0 + π) (fun q hq => hπ q (by simp [hq]))
        (by omega)
      simp only [List.length_cons, Nat.succ_mul]
      omega

/-- BREAK: attribution rests on inclusion. An honest member whose messages were
not included before `D` (it went offline, or the chain censored it) is counted as
a staller: it bears its cost and is slashed. -/
theorem break_missed_inclusion_slashed (R κ π c : Nat) (L : List Bool) (hc : 0 < c) :
    memberPay R κ π L false - c < 0 := by
  unfold memberPay; simp; omega

/-- Expected pay times `10_000` of an honest member whose messages miss inclusion
with probability `q` (bps) and who is otherwise paid `w` (`R` or `κ`). -/
def honestPayoffMiss (q w π c : Nat) : Int :=
  (((10000 - q) * w : Nat) : Int) - ((q * π : Nat) : Int) - ((10000 * c : Nat) : Int)

/-- **The price of a large penalty.**  An honest member that can miss inclusion
participates profitably exactly when `(1 - q)·w > c + q·π`: raising `π` to deter
stalling raises the bar for members with unreliable links, so `q` must stay small
(an assumption on honest liveness, not a theorem). -/
theorem honest_payoff_with_miss_iff (q w π c : Nat) :
    0 < honestPayoffMiss q w π c ↔ 10000 * c + q * π < (10000 - q) * w := by
  unfold honestPayoffMiss
  omega

/-- Pay compensation only from recovered funds after attribution and appeal.
    The full-collection lemmas above describe the fully funded case. -/
def releaseCompensation (attributed : Bool) (collected promised : Nat) : Nat :=
  if attributed then min collected promised else 0

theorem releaseCompensation_safe (a : Bool) (c p : Nat) :
    releaseCompensation a c p ≤ c ∧
    (a = false → releaseCompensation a c p = 0) := by
  cases a <;> simp [releaseCompensation]
  exact Nat.min_le_left c p

#print axioms releaseCompensation_safe

end FlchainFormal.MoE

section Axioms
open FlchainFormal.MoE
#print axioms trainGroup_comm
#print axioms trainAll_perm
#print axioms verify_local
#print axioms break_coupled_updates_order_dependent
#print axioms per_group_any_fabrication_strictly_loses
#print axioms break_task_level_collateral_big_group
#print axioms runtime_bond_inequality_iff
#print axioms break_group_cost_above_reward
#print axioms break_exact_routing_check_fails_honest
#print axioms margin_rule_never_fails_honest
#print axioms margin_rule_catches_clear_misroute
#print axioms argmax_agrees_beyond_margin
#print axioms misrouted_steps_detect_ge_linear
#print axioms shares_le_pool
#print axioms pool_lt_shares_add_groups
#print axioms break_exact_split
#print axioms stall_le_sum
#print axioms barrier_sixteen_groups_one_percent
#print axioms barrier_sixty_four_groups_one_percent
#print axioms replicas_fit_iff
#print axioms sixteen_groups_exceed_caps
#print axioms epochAuditBytes_partition_invariant
#print axioms audit_traffic_ratio
#print axioms trillion_needs_groups
#print axioms trillion_commitments
#print axioms trillion_with_64_groups
#print axioms trillion_epoch_audit_bytes
#print axioms linked_openings_agree
#print axioms eitherWeight_ge
#print axioms design_memory_arithmetic
#print axioms route_pass_of_honest
#print axioms route_margin_least
#print axioms route_fail_of_clear_misroute
#print axioms route_detection_gap_least
#print axioms route_pass_near_optimal
#print axioms route_committee_pass
#print axioms int_mul_le_mul_iff_of_pos
#print axioms routePass_scale
#print axioms bond_mul_eq
#print axioms bondThreshold_sufficient
#print axioms bondThreshold_least
#print axioms bondInequality_mono
#print axioms bondThreshold_le_iff
#print axioms required_mono
#print axioms bondThreshold_mono
#print axioms runtime_bondThreshold_le_minBond_iff
#print axioms eligible_bond_inequality
#print axioms eligible_exists
#print axioms rewardFloor_covers
#print axioms rewardFloor_least
#print axioms honest_profitable
#print axioms expect2_add
#print axioms expect2_mono
#print axioms expect2_lower
#print axioms realizedRel_gap
#print axioms collateral_beats_cost
#print axioms release_gap_single
#print axioms realizedTotalRel_gap
#print axioms release_robust_fabrication_loses
#print axioms realizedRel_fab_le
#print axioms collateral_beats_reward
#print axioms expect2_fab_bound
#print axioms release_fabrication_negative
#print axioms crank_before_deadline
#print axioms crank_after_deadline_complete
#print axioms crank_preserves_finalized
#print axioms crank_released_only_open
#print axioms crank_local
#print axioms applyStep_not_open
#print axioms runSteps_terminal
#print axioms complete_stable
#print axioms runSteps_complete
#print axioms mergeEpoch_not_finalized
#print axioms mergeEpoch_finalized
#print axioms countTrue_le
#print axioms sumAW_nil
#print axioms sumAW_cons
#print axioms expect_countTrue
#print axioms sumAW_le
#print axioms expect_const_sub
#print axioms expected_finalized_ge
#print axioms trainAllR_perm
#print axioms trainAllR_replica_perm
#print axioms break_order_dependent_aggregation
#print axioms servable_iff
#print axioms minBond_serves_iff
#print axioms break_group_unservable_min_pool
#print axioms honest_profitable_iff
#print axioms break_forced_release_honest_loses
#print axioms released_not_carried
#print axioms crank_can_advance
#print axioms advance_needs_terminal
#print axioms break_release_advances_unfinalized
#print axioms runEpochs_untouched
#print axioms released_epoch_keeps
#print axioms crankRange_touches
#print axioms crankBatches_complete
#print axioms crankBatches_preserves_finalized
#print axioms expected_landed_no_release
#print axioms all_land_unchanged_by_release
#print axioms keepers_add_stallers
#print axioms treasury_nonneg
#print axioms keeper_never_loses
#print axioms keeper_pay_release_invisible
#print axioms honest_payoff_pen_nonneg
#print axioms honest_payoff_pen_pos
#print axioms stall_unprofitable
#print axioms coalition_stall_loses
#print axioms stallPenalty_works
#print axioms eligibleStall_exists
#print axioms break_missed_inclusion_slashed
#print axioms honest_payoff_with_miss_iff
#print axioms break_unreserved_admission
#print axioms stalledDemand_le_reserved
#print axioms admit_reserves
#print axioms close_frees
#print axioms reserved_stalls_collectable
#print axioms reserved_round_count
end Axioms
