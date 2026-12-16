/-!
# Verifier fingerprint index (runtime spec 56, ADR 0093)

Spec 56 stops scanning the whole `VerifierList` on every committee draw.
`flchain-task-registry` keeps, for each runtime fingerprint `f`, the entry
`VerifiersByFingerprint[f]`: the verifiers in `VerifierList` order for which
`verifier_declares_fingerprint(v, f)` holds (bond at least the minimum, no
pending unbond, `f` declared). fl-pow draws base and challenge committees
from that entry.

This file proves the three facts the change relies on:

* `index_eq_filter`: the entry, defined recursively, is the scan.
* `draw_unchanged`: any draw that is a function of the candidate list after
  the exclusion filter (the audited worker; for a challenge also the
  challenger and the base committee) and of the pinned entropy picks the same
  committee from the entry as from the scan. The runtime picks by
  `blake2_256(..) % len` and removes the pick, so candidate ORDER matters;
  both sides here are the same list, order included.
* `refresh_eq_scan`: the refresh that runs after a call changes one
  verifier's inputs keeps every entry equal to the scan. Every other
  verifier's eligibility is unchanged by such a call, so the new entry is the
  list filtered by "is `who` now eligible" for `who` and by "was already in
  the entry" for everyone else.

What is NOT proved here: that the Rust insertion search
(`refresh_verifier_fingerprint_index`, insert before the first member that
stands later in `VerifierList`) computes that filtered list, and that every
call that changes an input runs the refresh. Both are checked by the
task-registry tests `verifier_fingerprint_index_matches_the_scan_after_every_change`
(3000 random bond, unbond, claim, slash and declaration steps, index compared
with the scan after every step) and `verifier_fingerprint_index_keeps_verifier_list_order`,
and by the fl-pow tests that compare live draws with a draw written against
the scan.

Core Lean only; no `sorry`.
-/

namespace FlchainFormal.VerifierIndex

/-- The index entry for fingerprint `f`, built from `VerifierList`. -/
def index {V F : Type} (elig : V → F → Bool) : List V → F → List V
  | [], _ => []
  | v :: vs, f => if elig v f then v :: index elig vs f else index elig vs f

/-- Reading the entry gives exactly what scanning `VerifierList` gives. -/
theorem index_eq_filter {V F : Type} (elig : V → F → Bool) (l : List V) (f : F) :
    index elig l f = l.filter (fun v => elig v f) := by
  induction l with
  | nil => rfl
  | cons v vs ih =>
    by_cases h : elig v f = true
    · simp [index, h, ih]
    · simp [index, h, ih]

/-- Any committee draw over the excluded candidate list and the pinned entropy
picks the same committee from the index as from the scan. -/
theorem draw_unchanged {V F E C : Type} (elig : V → F → Bool) (excl : V → Bool)
    (draw : List V → E → C) (l : List V) (f : F) (e : E) :
    draw ((index elig l f).filter excl) e
      = draw ((l.filter (fun v => elig v f)).filter excl) e := by
  rw [index_eq_filter]

/-- The refresh after a call that changes only `who`'s inputs: keep everyone
already in the entry, and decide `who` from its new eligibility. -/
def refresh {V : Type} [DecidableEq V] (list entry : List V) (who : V) (now : Bool) :
    List V :=
  list.filter (fun v => if v = who then now else decide (v ∈ entry))

/-- If the entry equals the scan under the old eligibility, and the call
changed eligibility for `who` only, the refreshed entry equals the scan under
the new eligibility. -/
theorem refresh_eq_scan {V : Type} [DecidableEq V] (list : List V) (old new : V → Bool)
    (who : V) (others : ∀ v, v ≠ who → new v = old v) :
    refresh list (list.filter old) who (new who) = list.filter new := by
  unfold refresh
  apply List.filter_congr
  intro v hv
  by_cases h : v = who
  · simp [h]
  · simp [h, List.mem_filter, hv, others v h]

/-- The same holds when `who` also leaves `VerifierList` (an unbond request):
it is filtered out because it is no longer in the list being walked. -/
theorem refresh_after_leave {V : Type} [DecidableEq V] (list : List V) (old new : V → Bool)
    (who : V) (others : ∀ v, v ≠ who → new v = old v) :
    refresh (list.filter (· ≠ who)) (list.filter old) who false
      = (list.filter (· ≠ who)).filter new := by
  unfold refresh
  apply List.filter_congr
  intro v hv
  have hne : v ≠ who := by simpa using (List.mem_filter.mp hv).2
  have hin : v ∈ list := (List.mem_filter.mp hv).1
  simp [hne, List.mem_filter, hin, others v hne]

end FlchainFormal.VerifierIndex
