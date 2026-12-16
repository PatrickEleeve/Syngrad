/-!
# Commitment batches (runtime spec 57, ADR 0094)

Spec 57 adds `FlPow.submit_commitment_batch` (call 21). A worker assigned to
the task (the leader) posts up to `MaxBatchLeaves` commitments of other
workers in one call. Each leaf carries its own worker's signature over
`blake2_256(("FLCHAIN-BATCH-LEAF-V1", genesis_hash, commitment))`. The chain
checks every leaf exactly as `submit_commitment` does, except that the
leaf signature takes the place of the VRF proof, and the leaf digest takes
the place of the VRF pre-output in the delayed audit draw. The call is
`#[transactional]`: if any leaf fails, no leaf is stored.

This file proves the facts the change relies on:

* No framing: every leaf the chain accepts is signed by the worker it names
  (`accepted_signed`, `unsigned_rejected`).
* All or nothing: one bad leaf leaves the state as it was
  (`batch_fails_if_any_leaf_fails`, `commit_unchanged_on_failure`), and an
  accepted batch passed the check on every leaf (`batch_ok_all_pass`).
* One commitment per (worker, epoch) key under any interleaving of single
  and batch submissions (`accept_nodup`); a batch that repeats a key, or
  holds a key already stored, is rejected whole (`batch_dup_rejected`,
  `batch_stored_rejected`); a worker left out of a batch can still submit
  alone (`omitted_can_submit`).
* Each leaf gets its own draw input as long as the leaf digest is injective,
  so a leader cannot make two leaves share one audit draw
  (`draw_inputs_distinct`), and a batch queues at most one audit per leaf
  (`selected_le`).
* Follow-up only, not in spec 57: a standing bond in place of per-commitment
  collateral covers every set of slashes if a worker may hold at most `B / s`
  open leaves (`bond_invariant`, `bond_covers`). Spec 57 still locks
  collateral per commitment.
* The per-block figures measured for spec 57 follow from the benchmark
  inputs (`*_per_block`, `batch_speedup_*`).

Assumptions not proved here: the signature scheme is unforgeable; blake2_256
is collision resistant on the encoded commitments; the audit entropy, pinned
`AuditEntropyDelayBlocks` after inclusion, is unknown when the leaves are
signed and stored. That a leaf signature is as hard to grind as a VRF output
rests on the last point: the leaf digest is fixed before the entropy exists,
exactly as the VRF pre-output is on the single path.

What is NOT proved here: that the Rust code matches these models. The
fl-pow tests `a_signed_batch_lands_every_leaf_like_a_single_submission`,
`a_batch_is_all_or_nothing_and_dedups_within_and_across_paths` and the
other batch tests check that.

Core Lean only; no `sorry`.
-/

namespace FlchainFormal.BatchRoot

/-! ## 1. No framing -/

/-- A leaf names a worker and carries a signature over its contents. -/
structure Leaf (W S M : Type) where
  worker : W
  msg : M
  sig : S

/-- The chain keeps only leaves whose signature verifies under the named worker's key. -/
def accept {W S M : Type} (verify : W → M → S → Bool) (ls : List (Leaf W S M)) :
    List (Leaf W S M) :=
  ls.filter (fun l => verify l.worker l.msg l.sig)

theorem accepted_signed {W S M : Type} (verify : W → M → S → Bool)
    (ls : List (Leaf W S M)) (l : Leaf W S M) (h : l ∈ accept verify ls) :
    verify l.worker l.msg l.sig = true := by
  unfold accept at h
  exact (List.mem_filter.mp h).2

/-- A leaf a worker never signed is never accepted, whoever posts the batch. -/
theorem unsigned_rejected {W S M : Type} (verify : W → M → S → Bool)
    (ls : List (Leaf W S M)) (l : Leaf W S M) (h : verify l.worker l.msg l.sig = false) :
    l ∉ accept verify ls := by
  intro hm
  have := accepted_signed verify ls l hm
  simp [h] at this

/-! ## 2. All or nothing -/

/-- Apply a per-leaf step that may fail; the batch fails if any step fails. -/
def applyAll {St L : Type} (f : St → L → Option St) : St → List L → Option St
  | st, [] => some st
  | st, l :: ls => (f st l).bind (fun st' => applyAll f st' ls)

/-- What `#[transactional]` keeps: the new state on success, the old one on failure. -/
def commit {St L : Type} (f : St → L → Option St) (st : St) (ls : List L) : St :=
  (applyAll f st ls).getD st

/-- If the step rejects every leaf that fails `ok`, whatever the state, a batch holding
such a leaf fails. -/
theorem batch_fails_if_any_leaf_fails {St L : Type} (f : St → L → Option St)
    (ok : L → Prop) (hf : ∀ st l, ¬ ok l → f st l = none) :
    ∀ (ls : List L) (st : St), (∃ l ∈ ls, ¬ ok l) → applyAll f st ls = none := by
  intro ls
  induction ls with
  | nil => intro st ⟨l, hl, _⟩; simp at hl
  | cons x xs ih =>
    intro st ⟨l, hl, hbad⟩
    simp only [applyAll]
    rcases List.mem_cons.mp hl with rfl | hxs
    · simp [hf st l hbad]
    · cases h : f st x with
      | none => simp
      | some st' => simpa using ih st' ⟨l, hxs, hbad⟩

theorem commit_unchanged_on_failure {St L : Type} (f : St → L → Option St)
    (ok : L → Prop) (hf : ∀ st l, ¬ ok l → f st l = none) (ls : List L) (st : St)
    (h : ∃ l ∈ ls, ¬ ok l) : commit f st ls = st := by
  simp [commit, batch_fails_if_any_leaf_fails f ok hf ls st h]

/-- An accepted batch passed the check on every leaf. -/
theorem batch_ok_all_pass {St L : Type} (f : St → L → Option St)
    (ok : L → Prop) (hf : ∀ st l, ¬ ok l → f st l = none) (ls : List L) (st st' : St)
    (h : applyAll f st ls = some st') : ∀ l ∈ ls, ok l := by
  intro l hl
  apply Classical.byContradiction
  intro hbad
  have := batch_fails_if_any_leaf_fails f ok hf ls st ⟨l, hl, hbad⟩
  rw [this] at h
  cases h

/-! ## 3. One commitment per key across both paths -/

/-- Submissions as the chain sees them: a single commitment, or a batch of keys. -/
inductive Op (K : Type) where
  | single : K → Op K
  | batch : List K → Op K

/-- Store a key, or fail if it is already stored (`ensure_not_submitted`). The batch path
records each leaf before checking the next, so a repeated key fails too. -/
def insertKey {K : Type} [DecidableEq K] (acc : List K) (k : K) : Option (List K) :=
  if k ∈ acc then none else some (k :: acc)

/-- One submission; a failed one leaves the stored keys as they were. -/
def step {K : Type} [DecidableEq K] (acc : List K) : Op K → List K
  | .single k => (insertKey acc k).getD acc
  | .batch ks => commit insertKey acc ks

def run {K : Type} [DecidableEq K] (acc : List K) (ops : List (Op K)) : List K :=
  ops.foldl step acc

theorem insertKey_nodup {K : Type} [DecidableEq K] (acc acc' : List K) (k : K)
    (h : acc.Nodup) (he : insertKey acc k = some acc') : acc'.Nodup := by
  unfold insertKey at he
  split at he
  · cases he
  · next hk =>
    cases he
    exact List.nodup_cons.mpr ⟨hk, h⟩

theorem applyAll_insert_nodup {K : Type} [DecidableEq K] (ks : List K) :
    ∀ acc acc' : List K, acc.Nodup → applyAll insertKey acc ks = some acc' → acc'.Nodup := by
  induction ks with
  | nil => intro acc acc' h he; simp [applyAll] at he; exact he ▸ h
  | cons k ks ih =>
    intro acc acc' h he
    simp only [applyAll] at he
    cases hi : insertKey acc k with
    | none => rw [hi] at he; cases he
    | some mid =>
      rw [hi] at he
      exact ih mid acc' (insertKey_nodup acc mid k h hi) he

theorem step_nodup {K : Type} [DecidableEq K] (acc : List K) (op : Op K) (h : acc.Nodup) :
    (step acc op).Nodup := by
  cases op with
  | single k =>
    simp only [step]
    cases hi : insertKey acc k with
    | none => simpa using h
    | some acc' => simpa using insertKey_nodup acc acc' k h hi
  | batch ks =>
    simp only [step, commit]
    cases ha : applyAll insertKey acc ks with
    | none => simpa using h
    | some acc' => simpa using applyAll_insert_nodup ks acc acc' h ha

/-- Under any interleaving of single and batch submissions, no key is stored twice. -/
theorem accept_nodup {K : Type} [DecidableEq K] (ops : List (Op K)) :
    ∀ acc : List K, acc.Nodup → (run acc ops).Nodup := by
  induction ops with
  | nil => intro acc h; exact h
  | cons op ops ih => intro acc h; exact ih _ (step_nodup acc op h)

/-- A batch that holds a key already stored is rejected whole. -/
theorem batch_stored_rejected {K : Type} [DecidableEq K] (acc ks : List K) (k : K)
    (hk : k ∈ acc) (hks : k ∈ ks) : step acc (.batch ks) = acc := by
  have key : ∀ (ks : List K) (a : List K), (∀ x ∈ acc, x ∈ a) → k ∈ ks →
      applyAll insertKey a ks = none := by
    intro ks
    induction ks with
    | nil => intro a _ h; simp at h
    | cons x xs ih =>
      intro a ha h
      simp only [applyAll]
      rcases List.mem_cons.mp h with rfl | hxs
      · simp [insertKey, ha _ hk]
      · cases hi : insertKey a x with
        | none => simp
        | some a' =>
          simp only [Option.bind_some]
          apply ih a' _ hxs
          intro y hy
          unfold insertKey at hi
          split at hi
          · cases hi
          · cases hi; exact List.mem_cons_of_mem _ (ha y hy)
  simp [step, commit, key ks acc (fun _ h => h) hks]

/-- A batch that repeats a key is rejected whole, even if the key is new. -/
theorem batch_dup_rejected {K : Type} [DecidableEq K] (acc pre mid post : List K) (k : K) :
    step acc (.batch (pre ++ k :: mid ++ k :: post)) = acc := by
  simp only [step, commit]
  -- After `pre ++ k :: mid`, `k` is stored, so the second `k` fails.
  have stored : ∀ (xs : List K) (a a' : List K), applyAll insertKey a xs = some a' →
      ∀ y, y ∈ a → y ∈ a' := by
    intro xs
    induction xs with
    | nil => intro a a' h y hy; simp [applyAll] at h; exact h ▸ hy
    | cons x xs ih =>
      intro a a' h y hy
      simp only [applyAll] at h
      cases hi : insertKey a x with
      | none => rw [hi] at h; cases h
      | some m =>
        rw [hi] at h
        apply ih m a' h y
        unfold insertKey at hi
        split at hi
        · cases hi
        · cases hi; exact List.mem_cons_of_mem _ hy
  have split : ∀ (xs ys : List K) (a : List K),
      applyAll insertKey a (xs ++ ys) = (applyAll insertKey a xs).bind
        (fun a' => applyAll insertKey a' ys) := by
    intro xs
    induction xs with
    | nil => intro ys a; simp [applyAll]
    | cons x xs ih =>
      intro ys a
      simp only [List.cons_append, applyAll]
      cases insertKey a x with
      | none => simp
      | some m => simpa using ih ys m
  have hnone : applyAll insertKey acc (pre ++ k :: mid ++ k :: post) = none := by
    rw [show pre ++ k :: mid ++ k :: post = (pre ++ [k] ++ mid) ++ (k :: post) by simp]
    rw [split]
    cases ha : applyAll insertKey acc (pre ++ [k] ++ mid) with
    | none => simp
    | some a' =>
      have hk : k ∈ a' := by
        rw [split, split] at ha
        cases h1 : applyAll insertKey acc pre with
        | none => rw [h1] at ha; cases ha
        | some a1 =>
          rw [h1] at ha
          simp only [Option.bind_some] at ha
          cases h2 : applyAll insertKey a1 [k] with
          | none => rw [h2] at ha; cases ha
          | some a2 =>
            rw [h2] at ha
            simp only [Option.bind_some] at ha
            apply stored mid a2 a' ha k
            simp only [applyAll, insertKey] at h2
            split at h2
            · cases h2
            · simp at h2; rw [← h2]; exact List.mem_cons_self
      simp [applyAll, insertKey, hk]
  rw [hnone]; rfl

/-- A worker whose key no batch took can still submit alone, and is then stored. -/
theorem omitted_can_submit {K : Type} [DecidableEq K] (acc : List K) (k : K)
    (hk : k ∉ acc) : k ∈ step acc (.single k) := by
  simp [step, insertKey, hk]

/-! ## 4. The audit draw of each leaf -/

/-- The draw input of leaf `c`: its digest (standing in for the VRF pre-output) and the
entropy pinned after inclusion. -/
def drawInput {C D E : Type} (digest : C → D) (c : C) (entropy : E) : D × E :=
  (digest c, entropy)

/-- If the digest is injective, two different leaves never share a draw input. -/
theorem draw_inputs_distinct {C D E : Type} (digest : C → D)
    (hinj : ∀ a b, digest a = digest b → a = b) (entropy : E) (a b : C) (h : a ≠ b) :
    drawInput digest a entropy ≠ drawInput digest b entropy := by
  intro he
  simp only [drawInput, Prod.mk.injEq] at he
  exact h (hinj a b he.1)

/-- Which leaves are selected: those whose draw scores at or under the threshold. -/
def selected {C D E : Type} (score : D × E → Nat) (threshold : Nat) (digest : C → D)
    (leaves : List C) (entropy : E) : List C :=
  leaves.filter (fun c => decide (score (drawInput digest c entropy) ≤ threshold))

/-- A batch never schedules more audits than it has leaves; each selected leaf goes to
the metered committee path, so the batch call itself does no committee draw. -/
theorem selected_le {C D E : Type} (score : D × E → Nat) (t : Nat) (digest : C → D)
    (leaves : List C) (entropy : E) :
    (selected score t digest leaves entropy).length ≤ leaves.length :=
  List.length_filter_le _ _

/-! ## 5. Follow-up, not in spec 57: a standing bond -/

/-- A worker's bond `B`, the slash `s` per bad leaf, and its open (unresolved) leaves. -/
structure BondState where
  bond : Nat
  slash : Nat
  openLeaves : Nat

def Covered (st : BondState) : Prop := st.openLeaves * st.slash ≤ st.bond

/-- Admission: a new leaf is accepted only if the bond still covers every open leaf. -/
def admit (st : BondState) : BondState :=
  if (st.openLeaves + 1) * st.slash ≤ st.bond then { st with openLeaves := st.openLeaves + 1 }
  else st

def resolveClean (st : BondState) : BondState := { st with openLeaves := st.openLeaves - 1 }

def resolveSlash (st : BondState) : BondState :=
  if 0 < st.openLeaves then
    { st with openLeaves := st.openLeaves - 1, bond := st.bond - st.slash }
  else st

inductive BondOp where
  | admit | clean | slash

def bondStep (st : BondState) : BondOp → BondState
  | .admit => admit st
  | .clean => resolveClean st
  | .slash => resolveSlash st

theorem bond_step_covered (st : BondState) (op : BondOp) (h : Covered st) :
    Covered (bondStep st op) := by
  unfold Covered at *
  cases op with
  | admit =>
    simp only [bondStep, admit]
    split
    · assumption
    · exact h
  | clean =>
    simp only [bondStep, resolveClean]
    have : (st.openLeaves - 1) * st.slash ≤ st.openLeaves * st.slash :=
      Nat.mul_le_mul_right _ (Nat.sub_le _ _)
    omega
  | slash =>
    simp only [bondStep, resolveSlash]
    split
    · next hp =>
      have e : (st.openLeaves - 1) * st.slash = st.openLeaves * st.slash - st.slash := by
        rw [Nat.sub_mul, Nat.one_mul]
      have : st.slash ≤ st.openLeaves * st.slash := by
        have := Nat.mul_le_mul_right st.slash (Nat.succ_le_of_lt hp)
        simpa using this
      simp only
      omega
    · exact h

/-- Whatever sequence of admissions, clean resolutions and slashes happens, the bond
covers every open leaf. -/
theorem bond_invariant (ops : List BondOp) :
    ∀ st : BondState, Covered st → Covered (ops.foldl bondStep st) := by
  induction ops with
  | nil => intro st h; exact h
  | cons op ops ih => intro st h; exact ih _ (bond_step_covered st op h)

/-- Hence any `k` slashes of open leaves are paid from the bond. -/
theorem bond_covers (st : BondState) (k : Nat) (hk : k ≤ st.openLeaves) (h : Covered st) :
    k * st.slash ≤ st.bond :=
  Nat.le_trans (Nat.mul_le_mul_right _ hk) h

/-! ## 6. Conditional ordinary-call budget (spec 57)

Tenths of a microsecond. Assume full batches, 25% sampling, determinate
uncontested votes, and no other normal traffic. Initialization has a separate
budget. This arithmetic excludes network latency, packing, other phases and
contention. There is no claim of observed end-to-end throughput. -/
def leafTenths : Nat := 3 * 2450 + 15 * 250 + 15 * 1000
def batchFixedTenths : Nat := 3 * 2500 + 29 * 250 + 17 * 1000
def votesTenths : Nat := 27300
def terminalTenths : Nat := (168 * (250 + 1000) + 3000) / 4
/-- Keep 32 times the per-commitment weight to avoid rounding. -/
def batchCost32 : Nat := 32 * (leafTenths + votesTenths + terminalTenths) + batchFixedTenths
def singleCost32 : Nat := 32 * (63250 + votesTenths + terminalTenths)
def normal32 : Nat := 32 * 7500000

theorem terminal_share : terminalTenths = 53250 := by decide
theorem batch_per_block : normal32 / batchCost32 = 69 := by decide
theorem single_per_block : normal32 / singleCost32 = 52 := by decide
theorem batch_speedup_bounds : batchCost32 * 133 ≤ singleCost32 * 100 ∧
    singleCost32 * 100 < batchCost32 * 134 := by decide
theorem ordinary_work_blocks :
    358 * normal32 < 24975 * batchCost32 ∧ 24975 * batchCost32 ≤ 359 * normal32 := by decide
theorem earliest_uncontested_seconds : (5 + 200 + 600) * 3 = (2415 : Nat) := by decide

end FlchainFormal.BatchRoot

#print axioms FlchainFormal.BatchRoot.accepted_signed
#print axioms FlchainFormal.BatchRoot.commit_unchanged_on_failure
#print axioms FlchainFormal.BatchRoot.batch_ok_all_pass
#print axioms FlchainFormal.BatchRoot.accept_nodup
#print axioms FlchainFormal.BatchRoot.batch_stored_rejected
#print axioms FlchainFormal.BatchRoot.batch_dup_rejected
#print axioms FlchainFormal.BatchRoot.omitted_can_submit
#print axioms FlchainFormal.BatchRoot.draw_inputs_distinct
#print axioms FlchainFormal.BatchRoot.selected_le
#print axioms FlchainFormal.BatchRoot.bond_invariant
#print axioms FlchainFormal.BatchRoot.batch_speedup_bounds
