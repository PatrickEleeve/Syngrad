import FlchainFormal.Params

/-!
# Audit and collateral lifecycle of one FL-PoW commitment, as a state machine

Source of truth: `chain/pallets/fl-pow/src/lib.rs` (cited below as `lib.rs:N`),
`chain/pallets/rewards/src/lib.rs`, `chain/runtime/src/lib.rs` and
`fl/flchain_fl/transcript_audit.py` at commit
`22d75cffca3e59922edfa3c8cf82b55a0dc6c469` (runtime spec 52 / FL protocol 13).
TLA+ counterparts: `docs/evidence/2026-11-12/CollateralLifecycle.tla` and
`AuditLifecycle.tla`.

The model follows ONE commitment, identified on chain by its `audit_key`
`(task, worker, epoch, shard)`, from admission to the terminal fate of its
collateral `K` (named reserve `flcollat`) and of its reward contribution.

What is proved (all over every reachable state, by induction over traces):

* exactly-once settlement and token conservation;
* terminal states hold no collateral; every non-terminal state has an exit made
  only of time passing and permissionless cranks (under named assumptions);
* forfeiture only after a final FAIL or a missing reveal, and an honest-worker
  theorem under explicit assumptions;
* a VRF-selected commitment is never paid without a final PASS;
* the invariants of the two TLA+ modules (mapping at the end of the file).

What is proved FALSE (machine-checked counterexamples, section "Breaks"):
committee collusion, a blocked challenge, a penalty-free exit for a worker that
publishes a digest and withholds the evidence, a permanent lock on a chain
without an audit policy, a FAIL that forfeits nothing after an anomaly
re-audit, and an honest worker that loses `K` by missing the commit window.

The list of what the model abstracts away is at the end of the file.
-/

namespace FlchainFormal.Lifecycle

open FlchainFormal.Params

/-! ## Constants not present in `Params.lean` -/

/-- `MaxAuditCommittee = ConstU32<7>` (`chain/runtime/src/lib.rs:895`). -/
def maxAuditCommittee : Nat := 7

/-- `MaxChallengeCommittee = ConstU32<14>` (`chain/runtime/src/lib.rs:899`). -/
def maxChallengeCommittee : Nat := 14

/-- `ChallengeCommitteeMultiplier = ConstU32<2>` (`chain/runtime/src/lib.rs:919`). -/
def challengeCommitteeMultiplier : Nat := 2

/-- `MaxChallengeAttempts = ConstU32<2>` (`chain/runtime/src/lib.rs:923`). -/
def maxChallengeAttempts : Nat := 2

/-- `MaxAuditVotes = ConstU32<32>` (`chain/runtime/src/lib.rs:932`): storage
bound of every committee and reveal list (`lib.rs:794`, `lib.rs:904`). -/
def maxAuditVotes : Nat := 32

/-- `AuditEntropyDelayBlocks = ConstU32<5>` (`chain/runtime/src/lib.rs:886`). -/
def auditEntropyDelayBlocks : Nat := 5

/-- `AuditVoteDeadlineBlocks = ConstU32<200>` (`chain/runtime/src/lib.rs:901`). -/
def auditVoteDeadlineBlocks : Nat := 200

/-- `AuditCommitPhaseBlocks = ConstU32<100>` (`chain/runtime/src/lib.rs:904`). -/
def auditCommitPhaseBlocks : Nat := 100

/-- `MissedAuditRevealSlashBps = ConstU32<1_000>` (`chain/runtime/src/lib.rs:931`);
the production observer applies the same base through
`SlashReason::MissingAuditReveal` (`chain/pallets/rewards/src/lib.rs:2567-2570`,
ADR 0084). -/
def missedAuditRevealSlashBps : Nat := 1000

/-- `EconomicSafetyMarginX100 = ConstU32<300>` (`chain/runtime/src/lib.rs:600`). -/
def economicSafetyMarginX100 : Nat := 300

/-- Horizon after which `retry_audit_committee` closes a committee-less audit:
`requested_at + entropy delay + vote window + challenge window`
(`lib.rs:3138-3142`). -/
def noCommitteeHorizonBlocks : Nat :=
  auditEntropyDelayBlocks + auditVoteDeadlineBlocks + challengeWindowBlocks

/-- Matches "805 blocks with current production settings"
(`docs/MATH_REVIEW_FOLLOWUP_2026-11-12.md`, "Late integration check"). -/
theorem noCommitteeHorizonBlocks_eq : noCommitteeHorizonBlocks = 805 := by decide

/-- `commitment_collateral` (`chain/pallets/task-registry/src/lib.rs:2221-2233`):
`K = ceil(lambda * max(C, (1-P) * R) / P)` in the runtime's integer form. -/
def commitmentCollateral (cost : Nat) : Nat :=
  let reward := baseRewardPerCommitment * (bpsDenom - auditProbabilityBps)
  let numerator := economicSafetyMarginX100 * max (cost * bpsDenom) reward
  let denominator := auditProbabilityBps * 100
  (numerator + (denominator - 1)) / denominator

/-- "900 at C=0" (`docs/OPEN_ISSUES_2026-11-12.md` §1). -/
theorem commitmentCollateral_cost_0 : commitmentCollateral 0 = 900 := by decide

/-- "1500 at C=125" (`docs/OPEN_ISSUES_2026-11-12.md` §1). -/
theorem commitmentCollateral_cost_125 : commitmentCollateral 125 = 1500 := by decide

/-! ## The verdict rule -/

/-- Quorum: `members.saturating_mul(2).div_ceil(3).max(1)`
(`lib.rs:2690` base vote, `lib.rs:2517` challenge vote). -/
def threshold (n : Nat) : Nat := max ((2 * n + 2) / 3) 1

/-- Verdict from the revealed votes (`lib.rs:2713-2722` base,
`lib.rs:2523-2531` challenge). `none` is INCONCLUSIVE. Without a committed
reveal digest no determinate verdict exists, whatever the votes say. PASS is
tested first. -/
def tally (digest : Bool) (n pass fail : Nat) : Option Bool :=
  if digest = false then none
  else if threshold n ≤ pass then some true
  else if threshold n ≤ fail then some false
  else none

/-- Size of the second-opinion committee drawn for a base committee of `orig`
members (`lib.rs:3958-3962`): strictly larger than the original. -/
def challengeTarget (orig : Nat) : Nat :=
  max (min (max orig 1 * challengeCommitteeMultiplier) maxChallengeCommittee) (max orig 1 + 1)

theorem threshold_seven : threshold 7 = 5 := by decide
theorem threshold_fourteen : threshold 14 = 10 := by decide
theorem challengeTarget_seven : challengeTarget 7 = 14 := by decide

theorem threshold_pos (n : Nat) : 1 ≤ threshold n := by
  unfold threshold; exact Nat.le_max_right _ _

theorem threshold_le {n : Nat} (h : 1 ≤ n) : threshold n ≤ n := by
  unfold threshold
  exact Nat.max_le.mpr ⟨by omega, h⟩

/-- Two disjoint quorums do not fit in one committee. -/
theorem threshold_majority (n : Nat) : n < 2 * threshold n := by
  have h : (2 * n + 2) / 3 ≤ threshold n := by unfold threshold; exact Nat.le_max_left _ _
  have h1 := threshold_pos n
  omega

theorem tally_some_digest {d : Bool} {n p f : Nat} {v : Bool}
    (h : tally d n p f = some v) : d = true := by
  cases d
  · simp [tally] at h
  · rfl

theorem tally_pass {n p : Nat} (f : Nat) (h : threshold n ≤ p) :
    tally true n p f = some true := by
  simp [tally, h]

theorem tally_fail {n p f : Nat} (hp : p < threshold n) (hf : threshold n ≤ f) :
    tally true n p f = some false := by
  have : ¬ threshold n ≤ p := by omega
  simp [tally, this, hf]

theorem tally_none {n p f : Nat} (d : Bool) (hp : p < threshold n) (hf : f < threshold n) :
    tally d n p f = none := by
  have h1 : ¬ threshold n ≤ p := by omega
  have h2 : ¬ threshold n ≤ f := by omega
  simp [tally, h1, h2]

theorem tally_no_digest (n p f : Nat) : tally false n p f = none := by
  simp [tally]

/-- Fewer than a quorum of FAIL votes can never produce a FAIL verdict. -/
theorem tally_ne_fail {d : Bool} {n p f : Nat} (hf : f < threshold n) :
    tally d n p f ≠ some false := by
  have h2 : ¬ threshold n ≤ f := by omega
  unfold tally
  by_cases hd : d = false
  · simp [hd]
  · by_cases hp : threshold n ≤ p
    · simp [hd, hp]
    · simp [hd, hp, h2]

/-! ## States and events -/

/-- Lifecycle phase. The first five are unresolved, the rest terminal. Names
follow `CollateralLifecycle.tla`; `unavailable` (committee-unavailable timeout)
has no TLA+ counterpart. -/
inductive Phase
  | selecting | noCommittee | voting | provisional | challenged
  | clear | dropped | finalPass | finalFail | undecided | missed | unavailable
  deriving DecidableEq, Repr

/-- TLA+ `Unresolved`. -/
def Phase.unresolved : Phase → Bool
  | .selecting | .noCommittee | .voting | .provisional | .challenged => true
  | _ => false

/-- TLA+ `Final`. -/
def Phase.final (p : Phase) : Bool := !p.unresolved

/-- Terminal phases whose entry notifies the rewards observer that the
contribution must not be paid. -/
def Phase.withholds : Phase → Bool
  | .dropped | .finalFail | .undecided | .missed | .unavailable => true
  | _ => false

/-- Coarse clock of the current phase. `voting`/`challenged`: `early` is the
commit-only phase, `mid` the reveal-only phase, `late` means the reveal
deadline passed (`lib.rs:3866-3874`). `provisional`: the challenge window is
open until `late` (`lib.rs:2741-2742`). `noCommittee`: `late` means the fixed
horizon passed (`lib.rs:3138-3144`). -/
inductive Clock
  | early | mid | late
  deriving DecidableEq, Repr

def Clock.next : Clock → Clock
  | .early => .mid
  | .mid => .late
  | .late => .late

/-- TLA+ `resolvedVia`. -/
inductive Via
  | unset | prune | challenge
  deriving DecidableEq, Repr

/-- Chain state of one commitment. `vrfSelected` and `reaudited` are ghost
flags (history, not storage). -/
structure State where
  /-- lifecycle phase -/
  phase : Phase
  /-- clock of the current phase -/
  clock : Clock
  /-- the task has an audit policy, so `AuditPolicySnapshots[key]` can exist
  (`lib.rs:3300-3325`); fixed for the task's lifetime -/
  policy : Bool
  /-- `AuditRevealDigests[key]` is present (`lib.rs:3233`) -/
  digest : Bool
  /-- size of the base committee `AuditCommittees[key]` -/
  members : Nat
  /-- revealed PASS votes of the base committee -/
  passVotes : Nat
  /-- revealed FAIL votes of the base committee -/
  failVotes : Nat
  /-- provisional base verdict, `SettledAuditVotes[key].0` -/
  disputed : Option Bool
  /-- `AuditChallengeAttempts[key]` -/
  attempts : Nat
  /-- size of the live challenge committee -/
  cMembers : Nat
  /-- revealed PASS votes of the challenge committee -/
  cPass : Nat
  /-- revealed FAIL votes of the challenge committee -/
  cFail : Nat
  /-- how a final verdict was reached -/
  via : Via
  /-- `CommitmentCollaterals[key]`: the amount still reserved, if any -/
  collateral : Option Nat
  /-- number of `CommitmentCollateralReleased` events -/
  releases : Nat
  /-- number of `CommitmentCollateralForfeited` events -/
  forfeits : Nat
  /-- tokens unreserved back to the worker -/
  released : Nat
  /-- tokens burned -/
  burned : Nat
  /-- the rewards pallet holds a withhold marker for this contribution
  (`EpochAuditInconclusive` or `EpochAuditFailures`) -/
  withheld : Bool
  /-- base bond-slash rate charged for this commitment, in bps -/
  slashBps : Nat
  /-- `MissedAuditReveals` increments caused by this commitment -/
  misses : Nat
  /-- rewards settlement has processed this contribution -/
  settled : Bool
  /-- the phase in which the contribution was paid, if it was -/
  paidAt : Option Phase
  /-- ghost: the delayed VRF draw selected this commitment -/
  vrfSelected : Bool
  /-- ghost: an anomaly audit was scheduled after the VRF lifecycle ended -/
  reaudited : Bool
  deriving DecidableEq, Repr

/-- State right after `submit_commitment` succeeded: `K` reserved
(`lib.rs:1827-1832`, `lib.rs:3595-3618`), delayed selection queued
(`lib.rs:1834-1853`), contribution recorded but in escrow
(`lib.rs:1929-1940`, `lib.rs:3715-3718`). -/
def init (K : Nat) (policy : Bool) : State where
  phase := .selecting
  clock := .early
  policy := policy
  digest := false
  members := 0
  passVotes := 0
  failVotes := 0
  disputed := none
  attempts := 0
  cMembers := 0
  cPass := 0
  cFail := 0
  via := .unset
  collateral := some K
  releases := 0
  forfeits := 0
  released := 0
  burned := 0
  withheld := false
  slashBps := 0
  misses := 0
  settled := false
  paidAt := none
  vrfSelected := false
  reaudited := false

/-- Events. Parameters carry what the environment decides. -/
inductive Event
  /-- hook: delayed draw did not select the commitment -/
  | resolveNotSelected
  /-- hook: selected, but the task's audit queue was full -/
  | resolveNoSlot
  /-- hook: selected and scheduled; `n` members drawn (`0` = no committee) -/
  | resolveSelected (n : Nat)
  /-- crank 18 before the horizon; `n` members drawn (`0` = still none) -/
  | retryCommittee (n : Nat)
  /-- crank 18 at or after the horizon -/
  | retryTimeout
  /-- worker, call 19 -/
  | publishReveal
  /-- committee members, calls 8 and 9: `pass`/`fail` more reveals -/
  | castVotes (pass fail : Nat)
  /-- crank 10 -/
  | closeVote
  /-- bonded verifier other than the worker, call 11 -/
  | challenge
  /-- challenge committee members, calls 16 and 17 -/
  | castChallengeVotes (pass fail : Nat)
  /-- crank 12 -/
  | closeChallenge
  /-- crank 15 -/
  | pruneSettled
  /-- aggregation anomaly gate; `n` members drawn for the new audit -/
  | anomalyRequest (n : Nat)
  /-- rewards settlement crank -/
  | settleReward
  /-- time passes -/
  | tick
  deriving DecidableEq, Repr

/-- `settle_commitment_collateral(key, forfeit)` (`lib.rs:3622-3647`):
`CommitmentCollaterals::take(key)`, then burn (`slash_reserved_named`) or
unreserve; a no-op when the entry is already gone. -/
def settleCollateral (forfeit : Bool) (s : State) : State :=
  match s.collateral with
  | none => s
  | some amount =>
    if forfeit then
      { s with collateral := none, forfeits := s.forfeits + 1, burned := amount + s.burned }
    else
      { s with collateral := none, releases := s.releases + 1, released := amount + s.released }

/-- A scheduled audit gets its beacon and tries to draw a committee
(`lib.rs:3762-3786`, `draw_audit_committee` `lib.rs:4007-4156`). The size `n`
is 7 when sampled from the verifier pool (`lib.rs:4058`, `4090-4112`); the
bootstrap delegate fallback can have any size up to `MaxAuditVotes`
(`lib.rs:4113-4125`), so `n` stays a parameter. Without a
policy snapshot the draw fails (`lib.rs:4035-4045`); with an empty draw the
audit stays pending (`lib.rs:4127-4140`); otherwise the vote window opens
(`lib.rs:4146-4147`). -/
def openAudit (n : Nat) (s : State) : State :=
  if s.policy = true ∧ 0 < n then
    { s with phase := .voting, clock := .early, members := n, passVotes := 0, failVotes := 0 }
  else
    { s with phase := .noCommittee, clock := .early }

/-- `finalize_audit(.., passed, ..)` (`lib.rs:3409-3445`): pending audit removed,
result recorded, rewards observer notified (`on_audit_resolved`,
`chain/pallets/rewards/src/lib.rs:2500-2565`: a FAIL sets `EpochAuditFailures`
or slashes directly), collateral settled with `forfeit = !passed`
(`lib.rs:3434`), digest dropped (`lib.rs:3435`). Callers then clear the
provisional verdict and the attempt counter (`lib.rs:2620-2625`,
`lib.rs:2948-2953`). -/
def finalize (passed : Bool) (via : Via) (s : State) : State :=
  let s1 := settleCollateral (!passed) s
  { s1 with
    phase := if passed then .finalPass else .finalFail
    via := via
    disputed := none
    attempts := 0
    digest := false
    withheld := s1.withheld || !passed
    slashBps := if passed then s1.slashBps else s1.slashBps + auditFailureSlashBps }

/-- Terminal INCONCLUSIVE close. `missing = true` is the attributable case
(`lib.rs:2778-2828`): `on_audit_inconclusive` (`lib.rs:2793`), collateral
settled with `forfeit = reveal_missing` (`lib.rs:2794`), and for a missing
reveal the miss counter and the slash (`lib.rs:2795-2818`). The
committee-unavailable timeout uses `missing = false` (`lib.rs:3144-3161`). -/
def closeInconclusive (missing : Bool) (target : Phase) (s : State) : State :=
  let s1 := settleCollateral missing s
  { s1 with
    phase := target
    digest := false
    withheld := true
    slashBps := if missing then s1.slashBps + missedAuditRevealSlashBps else s1.slashBps
    misses := if missing then s1.misses + 1 else s1.misses }

/-- The transition function. `none` means the extrinsic is rejected (or the
hook does not apply) in that state. -/
def step (s : State) : Event → Option State
  /- `resolve_audit_selections`, `selected = false` and no pending audit:
     release (`lib.rs:3741`, `lib.rs:3787-3797`), escrow gate opens
     (`lib.rs:3801`). Runs in `on_initialize` (`lib.rs:1618-1623`). -/
  | .resolveNotSelected =>
    if s.phase = .selecting then
      some (settleCollateral false { s with phase := .clear })
    else none
  /- Selected but `schedule_audit` could not push (`lib.rs:4248-4259`):
     `on_audit_inconclusive` (`lib.rs:3742-3759`), then release because no
     pending audit exists (`lib.rs:3787-3797`). -/
  | .resolveNoSlot =>
    if s.phase = .selecting then
      some (settleCollateral false
        { s with phase := .dropped, withheld := true, vrfSelected := true })
    else none
  /- Selected and scheduled (`lib.rs:3742-3751`, `lib.rs:4235-4287`); beacon
     pinned and committee drawn in the same pass (`lib.rs:3762-3786`).
     Collateral stays reserved. -/
  | .resolveSelected n =>
    if s.phase = .selecting ∧ n ≤ maxAuditVotes then
      some (openAudit n { s with vrfSelected := true })
    else none
  /- `retry_audit_committee` before the horizon (`lib.rs:3091-3168`). Rejected
     without a policy snapshot (`lib.rs:3130-3133`). A failed draw changes
     nothing (`lib.rs:3163-3167`); in particular it does not move the horizon. -/
  | .retryCommittee n =>
    if s.phase = .noCommittee ∧ s.policy = true ∧ s.clock ≠ .late ∧ n ≤ maxAuditVotes then
      (if 0 < n then some (openAudit n s) else some s)
    else none
  /- `retry_audit_committee` at or after the horizon (`lib.rs:3144-3161`):
     non-attributable INCONCLUSIVE, release, withhold, no penalty. The policy
     check (`lib.rs:3130-3133`) precedes the timeout branch. -/
  | .retryTimeout =>
    if s.phase = .noCommittee ∧ s.policy = true ∧ s.clock = .late then
      some (closeInconclusive false .unavailable s)
    else none
  /- `commit_audit_reveal` (`lib.rs:3181-3242`): worker only, any non-zero
     digest (`lib.rs:3191-3194`), a first write only before the commit deadline
     (`lib.rs:3226-3231`). The idempotent retry (`lib.rs:3202-3208`) changes
     nothing and is not modelled. -/
  | .publishReveal =>
    if s.phase = .voting ∧ s.clock = .early ∧ s.digest = false then
      some { s with digest := true }
    else none
  /- `commit_audit_vote` (`lib.rs:2263-2300`) in the commit phase followed by
     `reveal_audit_vote` (`lib.rs:2305-2362`) in the reveal phase
     (`lib.rs:2327-2328`); one reveal per committee member
     (`lib.rs:2321`, `lib.rs:2343-2347`). Modelled as the batch of reveals. -/
  | .castVotes p f =>
    if s.phase = .voting ∧ s.clock = .mid ∧ s.passVotes + s.failVotes + p + f ≤ s.members then
      some { s with passVotes := s.passVotes + p, failVotes := s.failVotes + f }
    else none
  /- `close_audit_vote` (`lib.rs:2659-2830`), after the reveal deadline
     (`lib.rs:2668-2672`). A determinate verdict is only provisional
     (`lib.rs:2730-2777`): the pending audit, the digest and the collateral
     stay. Otherwise the audit ends INCONCLUSIVE (`lib.rs:2778-2828`). -/
  | .closeVote =>
    if s.phase = .voting ∧ s.clock = .late then
      match tally s.digest s.members s.passVotes s.failVotes with
      | some v => some { s with phase := .provisional, clock := .early, disputed := some v }
      | none =>
        some (closeInconclusive (!s.digest) (if s.digest then .undecided else .missed) s)
    else none
  /- `challenge_audit_verdict` (`lib.rs:2387-2465`): inside the window
     (`lib.rs:2405-2408`), attempts left (`lib.rs:2417-2422`), a strictly
     larger disjoint committee drawn or the call fails (`lib.rs:2428-2437`,
     `lib.rs:3958-3972`). The caller must be a bonded verifier other than the
     audited worker (`lib.rs:2395-2401`, `lib.rs:2415`). -/
  | .challenge =>
    if s.phase = .provisional ∧ s.clock ≠ .late ∧ s.attempts < maxChallengeAttempts
        ∧ challengeTarget s.members ≤ maxAuditVotes then
      some { s with
        phase := .challenged, clock := .early, attempts := s.attempts + 1
        cMembers := challengeTarget s.members, cPass := 0, cFail := 0 }
    else none
  /- `commit_audit_challenge_vote` (`lib.rs:2965-3008`) and
     `reveal_audit_challenge_vote` (`lib.rs:3013-3075`). -/
  | .castChallengeVotes p f =>
    if s.phase = .challenged ∧ s.clock = .mid ∧ s.cPass + s.cFail + p + f ≤ s.cMembers then
      some { s with cPass := s.cPass + p, cFail := s.cFail + f }
    else none
  /- `close_audit_challenge` (`lib.rs:2481-2651`). A determinate second verdict
     is final (`lib.rs:2537-2582`). An inconclusive one finalizes the base
     verdict once attempts are exhausted (`lib.rs:2532-2534`,
     `lib.rs:2583-2597`); otherwise the provisional verdict gets a fresh
     window (`lib.rs:2626-2640`). -/
  | .closeChallenge =>
    if s.phase = .challenged ∧ s.clock = .late then
      match tally s.digest s.cMembers s.cPass s.cFail with
      | some v => some (finalize v .challenge s)
      | none =>
        if maxChallengeAttempts ≤ s.attempts then
          match s.disputed with
          | some d => some (finalize d .challenge s)
          | none => none
        else some { s with phase := .provisional, clock := .early }
    else none
  /- `prune_settled_audit_votes` (`lib.rs:2915-2955`): window over
     (`lib.rs:2926-2929`), no open challenge (`lib.rs:2930-2933`), then the
     provisional verdict is finalized (`lib.rs:2940-2947`). -/
  | .pruneSettled =>
    if s.phase = .provisional ∧ s.clock = .late then
      match s.disputed with
      | some d => some (finalize d .prune s)
      | none => none
    else none
  /- `request_anomaly_audit` (`lib.rs:4175-4221`), called from the aggregation
     gate (`chain/pallets/aggregation/src/lib.rs:2535-2540`,
     `chain/runtime/src/lib.rs:724`), followed by the hook that pins the
     beacon and draws the committee (`lib.rs:3762-3786`). Refused after a
     terminal INCONCLUSIVE (`lib.rs:4184-4186`) and when a result or a pending
     audit exists (`lib.rs:4187-4195`), so it applies to `clear` and `dropped`
     only. It does NOT call `lock_commitment_collateral`. -/
  | .anomalyRequest n =>
    if (s.phase = .clear ∨ s.phase = .dropped) ∧ n ≤ maxAuditVotes then
      some (openAudit n { s with reaudited := true })
    else none
  /- Rewards settlement (`chain/pallets/rewards/src/lib.rs:1975-2109`): blocked
     while `has_unresolved_audit_work` (`rewards/src/lib.rs:1988-1989`,
     `lib.rs:3715-3718`); tasks with a failure or inconclusive marker are
     excluded from the payout (`rewards/src/lib.rs:2026-2109`). -/
  | .settleReward =>
    if s.phase.final = true ∧ s.settled = false then
      some { s with settled := true, paidAt := if s.withheld then none else some s.phase }
    else none
  /- Block production. -/
  | .tick => some { s with clock := s.clock.next }

/-- Run a trace; `none` if some event is rejected. -/
def run (s : State) : List Event → Option State
  | [] => some s
  | e :: es =>
    match step s e with
    | some s' => run s' es
    | none => none

/-- States reachable from admission with collateral `K` on a task whose audit
policy availability is `pol`. -/
inductive Reachable (K : Nat) (pol : Bool) : State → Prop
  | init : Reachable K pol (init K pol)
  | step {s s' : State} {e : Event} :
      Reachable K pol s → step s e = some s' → Reachable K pol s'

theorem reachable_run {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s) :
    ∀ (es : List Event) (s' : State), run s es = some s' → Reachable K pol s' := by
  intro es
  induction es generalizing s with
  | nil => intro s' hr; simp [run] at hr; subst hr; exact h
  | cons e es ih =>
    intro s' hr
    simp only [run] at hr
    split at hr
    · next s1 hs => exact ih (Reachable.step h hs) s' hr
    · simp at hr

/-! ## The inductive invariant -/

/-- One strengthened invariant; every headline property is a corollary. -/
structure Inv (K : Nat) (pol : Bool) (s : State) : Prop where
  policy_const : s.policy = pol
  acct :
    (s.collateral = some K ∧ s.releases = 0 ∧ s.forfeits = 0 ∧ s.released = 0 ∧ s.burned = 0)
    ∨ (s.collateral = none ∧ s.releases = 1 ∧ s.forfeits = 0 ∧ s.released = K ∧ s.burned = 0)
    ∨ (s.collateral = none ∧ s.releases = 0 ∧ s.forfeits = 1 ∧ s.released = 0 ∧ s.burned = K)
  final_unlocked : s.phase.final = true → s.collateral = none
  locked_unres : s.phase.unresolved = true → s.reaudited = false → s.collateral = some K
  forfeit_cause : s.forfeits = 1 → s.phase = .finalFail ∨ s.phase = .missed
  fault_forfeits :
    s.reaudited = false → (s.phase = .finalFail ∨ s.phase = .missed) → s.forfeits = 1
  withheld_ok : s.phase.withholds = true → s.withheld = true
  fresh_selecting :
    s.phase = .selecting → s.vrfSelected = false ∧ s.reaudited = false ∧ s.settled = false
  fresh_clear : s.phase = .clear → s.vrfSelected = false ∧ s.reaudited = false
  unsettled_unpaid : s.settled = false → s.paidAt = none
  paid_ok : ∀ p, s.paidAt = some p → s.settled = true ∧
    ((p = .clear ∧ s.vrfSelected = false ∧ (s.reaudited = false → s.phase = .clear))
      ∨ (p = .finalPass ∧ s.phase = .finalPass))
  settled_final : s.reaudited = false → s.settled = true → s.phase.final = true
  disputed_some : (s.phase = .provisional ∨ s.phase = .challenged) → ∃ v, s.disputed = some v
  digest_kept : (s.phase = .provisional ∨ s.phase = .challenged) → s.digest = true
  via_set : (s.phase = .finalPass ∨ s.phase = .finalFail) → s.via ≠ .unset
  slash_cause : s.phase ≠ .finalFail → s.phase ≠ .missed → s.slashBps = 0 ∧ s.misses = 0
  slash_priced : (s.phase = .finalFail ∨ s.phase = .missed) → auditFailureSlashBps ≤ s.slashBps
  attempts_le : s.attempts ≤ maxChallengeAttempts

theorem inv_init (K : Nat) (pol : Bool) : Inv K pol (init K pol) := by
  constructor <;> simp [init, Phase.final, Phase.unresolved, Phase.withholds, maxChallengeAttempts]

/-- Closes the eighteen invariant fields after a transition has been unfolded:
normalise the hypotheses once, then discharge each field. -/
local macro "inv_close" : tactic =>
  `(tactic| ((try simp_all [Phase.final, Phase.unresolved, Phase.withholds, settleCollateral,
        finalize, closeInconclusive, maxChallengeAttempts, auditFailureSlashBps,
        missedAuditRevealSlashBps]) <;>
      constructor <;>
      simp_all [Phase.final, Phase.unresolved, Phase.withholds, settleCollateral, finalize,
        closeInconclusive, maxChallengeAttempts, auditFailureSlashBps,
        missedAuditRevealSlashBps] <;> omega))

theorem inv_tick {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .tick = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  cases hs
  exact ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
      hsc, hsp, hatt⟩

theorem inv_resolveNotSelected {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .resolveNotSelected = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

theorem inv_resolveNoSlot {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .resolveNoSlot = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

theorem inv_resolveSelected {K : Nat} {pol : Bool} {s s' : State} {n : Nat}
    (h : Inv K pol s) (hs : step s (.resolveSelected n) = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    simp only [openAudit]
    split <;> inv_close
  · simp at hs

theorem inv_retryCommittee {K : Nat} {pol : Bool} {s s' : State} {n : Nat}
    (h : Inv K pol s) (hs : step s (.retryCommittee n) = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · split at hs
    · cases hs
      simp only [openAudit]
      split <;> inv_close
    · cases hs
      exact ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
      hsc, hsp, hatt⟩
  · simp at hs

theorem inv_retryTimeout {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .retryTimeout = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    rcases hacct with hc | hc | hc <;> inv_close
  · simp at hs

theorem inv_publishReveal {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .publishReveal = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

theorem inv_castVotes {K : Nat} {pol : Bool} {s s' : State} {p f : Nat}
    (h : Inv K pol s) (hs : step s (.castVotes p f) = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

theorem inv_closeVote {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .closeVote = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · split at hs
    · rename_i v hv
      have hd := tally_some_digest hv
      cases hs
      inv_close
    · cases hs
      cases hd : s.digest <;> rcases hacct with hc | hc | hc <;> inv_close
  · simp at hs

theorem inv_challenge {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .challenge = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

theorem inv_castChallengeVotes {K : Nat} {pol : Bool} {s s' : State} {p f : Nat}
    (h : Inv K pol s) (hs : step s (.castChallengeVotes p f) = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · cases hs
    inv_close
  · simp at hs

/-- `finalize` preserves the invariant from a provisional verdict. -/
theorem inv_finalize_provisional {K : Nat} {pol : Bool} {s : State} (h : Inv K pol s)
    (hph : s.phase = .provisional) (v : Bool) (via : Via) (hv : via ≠ .unset) :
    Inv K pol (finalize v via s) := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  cases v <;> rcases hacct with hc | hc | hc <;> inv_close

/-- `finalize` preserves the invariant from an open challenge. -/
theorem inv_finalize_challenged {K : Nat} {pol : Bool} {s : State} (h : Inv K pol s)
    (hph : s.phase = .challenged) (v : Bool) (via : Via) (hv : via ≠ .unset) :
    Inv K pol (finalize v via s) := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  cases v <;> rcases hacct with hc | hc | hc <;> inv_close

theorem inv_closeChallenge {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .closeChallenge = some s') : Inv K pol s' := by
  simp only [step] at hs
  split at hs
  · rename_i hg
    split at hs
    · cases hs
      exact inv_finalize_challenged h hg.1 _ _ (by decide)
    · split at hs
      · split at hs
        · cases hs
          exact inv_finalize_challenged h hg.1 _ _ (by decide)
        · simp at hs
      · cases hs
        obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk,
          hvia, hsc, hsp, hatt⟩ := h
        inv_close
  · simp at hs

theorem inv_pruneSettled {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .pruneSettled = some s') : Inv K pol s' := by
  simp only [step] at hs
  split at hs
  · rename_i hg
    split at hs
    · cases hs
      exact inv_finalize_provisional h hg.1 _ _ (by decide)
    · simp at hs
  · simp at hs

theorem inv_anomalyRequest {K : Nat} {pol : Bool} {s s' : State} {n : Nat}
    (h : Inv K pol s) (hs : step s (.anomalyRequest n) = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · rename_i hg
    cases hs
    simp only [openAudit]
    rcases hg with ⟨hph | hph, hn⟩ <;> split <;> inv_close
  · simp at hs

theorem inv_settleReward {K : Nat} {pol : Bool} {s s' : State}
    (h : Inv K pol s) (hs : step s .settleReward = some s') : Inv K pol s' := by
  obtain ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, hfs, hfcl, hup, hpaid, hsf, hds, hdk, hvia,
    hsc, hsp, hatt⟩ := h
  simp only [step] at hs
  split at hs
  · rename_i hg
    obtain ⟨hfinal, hns⟩ := hg
    cases hs
    refine ⟨hpol, hacct, hfin, hlock, hfc, hff, hwh, ?_, hfcl, ?_, ?_, ?_, hds, hdk, hvia, hsc,
      hsp, hatt⟩
    · intro hph
      have hph' : s.phase = .selecting := hph
      rw [hph'] at hfinal
      simp [Phase.final, Phase.unresolved] at hfinal
    · intro hset
      simp at hset
    · intro p hp
      cases hw : s.withheld
      · cases hph : s.phase <;>
          simp_all [Phase.final, Phase.unresolved, Phase.withholds]
      · simp [hw] at hp
    · intro _ _
      exact hfinal
  · simp at hs

/-- Every transition preserves the invariant. -/
theorem inv_step {K : Nat} {pol : Bool} {s s' : State} {e : Event}
    (h : Inv K pol s) (hs : step s e = some s') : Inv K pol s' := by
  cases e with
  | resolveNotSelected => exact inv_resolveNotSelected h hs
  | resolveNoSlot => exact inv_resolveNoSlot h hs
  | resolveSelected n => exact inv_resolveSelected h hs
  | retryCommittee n => exact inv_retryCommittee h hs
  | retryTimeout => exact inv_retryTimeout h hs
  | publishReveal => exact inv_publishReveal h hs
  | castVotes p f => exact inv_castVotes h hs
  | closeVote => exact inv_closeVote h hs
  | challenge => exact inv_challenge h hs
  | castChallengeVotes p f => exact inv_castChallengeVotes h hs
  | closeChallenge => exact inv_closeChallenge h hs
  | pruneSettled => exact inv_pruneSettled h hs
  | anomalyRequest n => exact inv_anomalyRequest h hs
  | settleReward => exact inv_settleReward h hs
  | tick => exact inv_tick h hs

/-- The invariant holds in every reachable state. -/
theorem inv_reachable {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s) :
    Inv K pol s := by
  induction h with
  | init => exact inv_init K pol
  | step _ hs ih => exact inv_step ih hs

/-! ## 1. Exactly-once settlement and conservation

Basis in the code: `COMMITMENT_COLLATERAL_ID` is used at three sites only, all
in fl-pow: the reserve at admission (`lib.rs:3605-3610`), the burn
(`lib.rs:3629-3631`) and the release (`lib.rs:3638-3640`), the last two behind
`CommitmentCollaterals::take`. `settle_commitment_collateral` has four callers
(`lib.rs:2794`, `3151`, `3434`, `3788`). The worker-bond slashes use the
separate named reserve `WORKER_RESERVE_ID`
(`chain/pallets/rewards/src/lib.rs:1716-1726`,
`chain/pallets/task-registry/src/lib.rs:2399-2413`). -/

/-- Tokens of this commitment still reserved under `flcollat`. -/
def State.reserved (s : State) : Nat := s.collateral.getD 0

/-- The collateral is never both released and forfeited, never released twice
and never forfeited twice. Mirrors `CommitmentCollaterals::take`
(`lib.rs:3624-3626`). -/
theorem exactly_once_settlement {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) :
    s.releases + s.forfeits ≤ 1 ∧ s.releases ≤ 1 ∧ s.forfeits ≤ 1
      ∧ ¬ (1 ≤ s.releases ∧ 1 ≤ s.forfeits) := by
  rcases (inv_reachable h).acct with hc | hc | hc <;> omega

/-- Reserved + released + burned = `K` in every reachable state. -/
theorem token_conservation {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s) :
    s.reserved + s.released + s.burned = K := by
  rcases (inv_reachable h).acct with hc | hc | hc <;> simp [State.reserved, hc]

/-- The reserve entry is gone exactly when one settlement event was emitted,
and then the whole `K` went one way. -/
theorem settled_iff_unlocked {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s) :
    (s.collateral = none ↔ s.releases + s.forfeits = 1)
      ∧ (s.releases = 1 → s.released = K ∧ s.burned = 0)
      ∧ (s.forfeits = 1 → s.burned = K ∧ s.released = 0) := by
  rcases (inv_reachable h).acct with hc | hc | hc <;> simp [hc]

/-- A second settlement call is a no-op, whichever way either call points
(the property `tests.rs:5082-5086` checks on one example). -/
theorem settleCollateral_idempotent (a b : Bool) (s : State) :
    settleCollateral a (settleCollateral b s) = settleCollateral b s := by
  cases hc : s.collateral <;> cases b <;> simp [settleCollateral, hc]

/-! ## 2. Termination paths

Liveness assumptions, stated once. Lean proves that an exit made of the events
below EXISTS and is enabled; it does not prove that anyone takes it.

* (L1) blocks keep being produced (`tick`);
* (L2) some signed account submits the permissionless crank and it is
  included: `close_audit_vote` (call 10, `lib.rs:2659`),
  `prune_settled_audit_votes` (call 15, `lib.rs:2915`),
  `close_audit_challenge` (call 12, `lib.rs:2481`), `retry_audit_committee`
  (call 18, `lib.rs:3091`). None of these runs in a block hook;
* (L3) the task has an audit policy (`pol = true`); production genesis must
  provide one (`scripts/check_prod_spec.py:908-911`). Without it see
  `break_no_policy_locks_forever`;
* (L4) `finalize_audit` can append to `AuditResults` (`lib.rs:3419-3431`); a
  full buffer makes calls 12 and 15 fail until `prune_audit_results` runs.
  Not modelled.

Selection itself needs no crank: it runs in `on_initialize`
(`lib.rs:1618-1623`).
-/

/-- Terminal states hold no collateral. -/
theorem terminal_unlocked {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hf : s.phase.final = true) :
    s.collateral = none ∧ s.reserved = 0 ∧ s.releases + s.forfeits = 1 := by
  have hc := (inv_reachable h).final_unlocked hf
  have := (settled_iff_unlocked h).1.mp hc
  simp [State.reserved, hc, this]

/-- Time and permissionless cranks: no cooperation from the worker, a
committee member or a challenger. -/
def Event.isSystem : Event → Bool
  | .tick | .closeVote | .closeChallenge | .pruneSettled | .retryTimeout => true
  | _ => false

theorem Clock.next_next (c : Clock) : c.next.next = .late := by
  cases c <;> rfl

/-- In `selecting` the block hook has an outcome for every draw. -/
theorem selecting_resolves {s : State} (hph : s.phase = .selecting) :
    (step s .resolveNotSelected).isSome = true ∧ (step s .resolveNoSlot).isSome = true
      ∧ ∀ n, n ≤ maxAuditVotes → (step s (.resolveSelected n)).isSome = true := by
  refine ⟨by simp [step, hph], by simp [step, hph], ?_⟩
  intro n hn
  simp [step, hph, hn]

theorem settleCollateral_collateral (f : Bool) (s : State) :
    (settleCollateral f s).collateral = none := by
  cases hc : s.collateral <;> cases f <;> simp [settleCollateral, hc]

theorem settleCollateral_phase (f : Bool) (s : State) :
    (settleCollateral f s).phase = s.phase := by
  cases hc : s.collateral <;> cases f <;> simp [settleCollateral, hc]

theorem finalize_final (v : Bool) (via : Via) (s : State) :
    (finalize v via s).phase.final = true ∧ (finalize v via s).collateral = none := by
  cases v <;> simp [finalize, settleCollateral_collateral, Phase.final, Phase.unresolved]

theorem run_cons_of_step {s s1 : State} {e : Event} {es : List Event}
    (h : step s e = some s1) : run s (e :: es) = run s1 es := by
  simp [run, h]

/-- Two ticks always reach the end of the current window. -/
theorem run_tick_tick (s : State) (es : List Event) :
    run s (.tick :: .tick :: es) = run { s with clock := .late } es := by
  simp [run, step, Clock.next_next]

/-- Exit from a provisional verdict: wait out the window, then crank 15. -/
theorem exit_provisional {s : State} (hph : s.phase = .provisional)
    (hd : ∃ v, s.disputed = some v) :
    ∃ s', run s [.tick, .tick, .pruneSettled] = some s'
      ∧ s'.phase.final = true ∧ s'.collateral = none := by
  obtain ⟨v, hv⟩ := hd
  rw [run_tick_tick]
  simp [run, step, hph, hv, finalize_final]

/-- Exit from a committee-less audit: wait out the horizon, then crank 18. -/
theorem exit_noCommittee {s : State} (hph : s.phase = .noCommittee) (hpol : s.policy = true) :
    ∃ s', run s [.tick, .tick, .retryTimeout] = some s'
      ∧ s'.phase.final = true ∧ s'.collateral = none := by
  rw [run_tick_tick]
  simp [run, step, hph, hpol, closeInconclusive, settleCollateral_collateral, Phase.final,
    Phase.unresolved]

/-- Exit from an open vote: wait out the window and crank 10; a determinate
verdict then needs the challenge window and crank 15. -/
theorem exit_voting {s : State} (hph : s.phase = .voting) :
    ∃ es, (∀ e ∈ es, e.isSystem = true) ∧ ∃ s', run s es = some s'
      ∧ s'.phase.final = true ∧ s'.collateral = none := by
  cases ht : tally s.digest s.members s.passVotes s.failVotes with
  | none =>
    refine ⟨[.tick, .tick, .closeVote], by decide, ?_⟩
    rw [run_tick_tick]
    cases hd : s.digest <;> rw [hd] at ht <;>
      simp [run, step, hph, ht, closeInconclusive, settleCollateral_collateral,
        Phase.final, Phase.unresolved]
  | some v =>
    refine ⟨[.tick, .tick, .closeVote, .tick, .tick, .pruneSettled], by decide, ?_⟩
    rw [run_tick_tick]
    obtain ⟨s1, h1, hp1, hd1⟩ : ∃ s1, step { s with clock := .late } .closeVote = some s1
        ∧ s1.phase = .provisional ∧ s1.disputed = some v := by
      simp [step, hph, ht]
    rw [run_cons_of_step h1]
    exact exit_provisional hp1 ⟨v, hd1⟩

/-- Exit from an open challenge: wait out its vote window and crank 12; an
inconclusive attempt that is not the last returns to the provisional verdict,
which exits as above. -/
theorem exit_challenged {s : State} (hph : s.phase = .challenged)
    (hd : ∃ v, s.disputed = some v) :
    ∃ es, (∀ e ∈ es, e.isSystem = true) ∧ ∃ s', run s es = some s'
      ∧ s'.phase.final = true ∧ s'.collateral = none := by
  obtain ⟨d, hdv⟩ := hd
  cases ht : tally s.digest s.cMembers s.cPass s.cFail with
  | some v =>
    refine ⟨[.tick, .tick, .closeChallenge], by decide, ?_⟩
    rw [run_tick_tick]
    simp [run, step, hph, ht, finalize_final]
  | none =>
    by_cases hex : maxChallengeAttempts ≤ s.attempts
    · refine ⟨[.tick, .tick, .closeChallenge], by decide, ?_⟩
      rw [run_tick_tick]
      simp [run, step, hph, ht, hex, hdv, finalize_final]
    · refine ⟨[.tick, .tick, .closeChallenge, .tick, .tick, .pruneSettled], by decide, ?_⟩
      rw [run_tick_tick]
      obtain ⟨s1, h1, hp1, hd1⟩ : ∃ s1, step { s with clock := .late } .closeChallenge = some s1
          ∧ s1.phase = .provisional ∧ s1.disputed = some d := by
        simp [step, hph, ht, hex, hdv]
      rw [run_cons_of_step h1]
      exact exit_provisional hp1 ⟨d, hd1⟩

/-- Every reachable non-terminal state past selection has an exit to a terminal
state with the collateral settled, made only of `tick`s and permissionless
cranks, under (L1)-(L4). This covers the committee-unavailable timeout. -/
theorem crank_exit {K : Nat} {s : State} (h : Reachable K true s)
    (hu : s.phase.unresolved = true) (hns : s.phase ≠ .selecting) :
    ∃ es, (∀ e ∈ es, e.isSystem = true) ∧ ∃ s', run s es = some s'
      ∧ s'.phase.final = true ∧ s'.collateral = none := by
  have hinv := inv_reachable h
  cases hph : s.phase with
  | selecting => exact absurd hph hns
  | noCommittee =>
    exact ⟨_, by decide, exit_noCommittee hph hinv.policy_const⟩
  | voting => exact exit_voting hph
  | provisional =>
    exact ⟨_, by decide, exit_provisional hph (hinv.disputed_some (Or.inl hph))⟩
  | challenged => exact exit_challenged hph (hinv.disputed_some (Or.inr hph))
  | clear | dropped | finalPass | finalFail | undecided | missed | unavailable =>
    simp [hph, Phase.unresolved] at hu

/-- A failed committee retry changes nothing: it cannot push the horizon. -/
theorem retry_failed_draw_is_noop {s s' : State} (h : step s (.retryCommittee 0) = some s') :
    s' = s := by
  simp only [step] at h
  split at h <;> simp_all

/-- Once the horizon passed, the retry crank no longer draws a committee. -/
theorem no_draw_after_horizon (s : State) (n : Nat) (hc : s.clock = .late) :
    step s (.retryCommittee n) = none := by
  simp [step, hc]

/-- The timeout exit is closed to every audit that has a committee, a
provisional verdict or a challenge (`lib.rs:3109-3121`). -/
theorem timeout_only_without_committee (s : State) (hph : s.phase ≠ .noCommittee) :
    step s .retryTimeout = none := by
  simp [step, hph]

/-- At most `MaxChallengeAttempts` challenges per audit. -/
theorem challenge_attempts_bounded {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) : s.attempts ≤ maxChallengeAttempts :=
  (inv_reachable h).attempts_le

theorem no_challenge_after_attempts (s : State) (h : maxChallengeAttempts ≤ s.attempts) :
    step s .challenge = none := by
  have : ¬ s.attempts < maxChallengeAttempts := by omega
  simp [step, this]

/-! ## 3. Forfeiture only for cause, and the honest worker -/

/-- `K` is forfeited only in a state whose audit ended with a final FAIL or
with an attributable missing reveal. Holds for every reachable state,
including after an anomaly re-audit. -/
theorem forfeiture_only_for_cause {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) (hf : s.forfeits ≠ 0 ∨ s.burned ≠ 0) :
    s.phase = .finalFail ∨ s.phase = .missed := by
  have hinv := inv_reachable h
  apply hinv.forfeit_cause
  rcases hinv.acct with hc | hc | hc <;> rcases hf with hf | hf <;> simp_all

/-- Bond slashes and miss counts charged for this commitment have the same
two causes. -/
theorem penalty_only_for_cause {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) (hp : s.slashBps ≠ 0 ∨ s.misses ≠ 0) :
    s.phase = .finalFail ∨ s.phase = .missed := by
  have hinv := inv_reachable h
  by_cases h1 : s.phase = .finalFail
  · exact Or.inl h1
  · by_cases h2 : s.phase = .missed
    · exact Or.inr h2
    · have := hinv.slash_cause h1 h2
      rcases hp with hp | hp <;> simp_all

/-- What "honest" means to the chain, as a constraint on the two cranks that
tally votes.

* (A1, timely reveal) when the base vote closes, the worker's reveal digest is
  on chain. The worker must have called `commit_audit_reveal` before the commit
  deadline (`lib.rs:3226-3231`), 100 blocks after the committee was drawn.
* (A2, verdict correctness) no committee, base or challenge, reaches a FAIL
  quorum against it. PASS and INCONCLUSIVE both satisfy this.

`tally_ne_fail` shows (A2) holds whenever fewer than a quorum of the members
of each committee vote FAIL. -/
def HonestStep (s : State) : Event → Prop
  | .closeVote => s.digest = true ∧ tally true s.members s.passVotes s.failVotes ≠ some false
  | .closeChallenge => tally true s.cMembers s.cPass s.cFail ≠ some false
  | _ => True

/-- States reachable when every step satisfies (A1) and (A2). Everything else
(selection, committee availability, other verifiers, challengers, timing of
cranks) stays adversarial. -/
inductive HonestReachable (K : Nat) (pol : Bool) : State → Prop
  | init : HonestReachable K pol (init K pol)
  | step {s s' : State} {e : Event} :
      HonestReachable K pol s → HonestStep s e → step s e = some s' →
      HonestReachable K pol s'

theorem HonestReachable.reachable {K : Nat} {pol : Bool} {s : State}
    (h : HonestReachable K pol s) : Reachable K pol s := by
  induction h with
  | init => exact Reachable.init
  | step _ _ hs ih => exact Reachable.step ih hs

theorem settleCollateral_disputed (f : Bool) (s : State) :
    (settleCollateral f s).disputed = s.disputed := by
  cases hc : s.collateral <;> cases f <;> simp [settleCollateral, hc]

/-- Under (A1) and (A2) the lifecycle never enters `finalFail` or `missed` and
never holds a provisional FAIL. -/
theorem honest_inv {K : Nat} {pol : Bool} {s : State} (h : HonestReachable K pol s) :
    s.phase ≠ .finalFail ∧ s.phase ≠ .missed ∧ s.disputed ≠ some false := by
  induction h with
  | init => simp [init]
  | @step s s' e hr hh hs ih =>
    have hinv := inv_reachable hr.reachable
    obtain ⟨h1, h2, h3⟩ := ih
    cases e with
    | tick => simp only [step] at hs; cases hs; exact ⟨h1, h2, h3⟩
    | resolveNotSelected =>
      simp only [step] at hs
      split at hs
      · cases hs; simp [settleCollateral_phase, settleCollateral_disputed, h3]
      · simp at hs
    | resolveNoSlot =>
      simp only [step] at hs
      split at hs
      · cases hs; simp [settleCollateral_phase, settleCollateral_disputed, h3]
      · simp at hs
    | resolveSelected n =>
      simp only [step] at hs
      split at hs
      · cases hs; simp only [openAudit]; split <;> simp [h3]
      · simp at hs
    | retryCommittee n =>
      simp only [step] at hs
      split at hs
      · split at hs
        · cases hs; simp only [openAudit]; split <;> simp [h3]
        · cases hs; exact ⟨h1, h2, h3⟩
      · simp at hs
    | retryTimeout =>
      simp only [step] at hs
      split at hs
      · cases hs; simp [closeInconclusive, settleCollateral_disputed, h3]
      · simp at hs
    | publishReveal =>
      simp only [step] at hs
      split at hs
      · rename_i hg; cases hs; simp [hg.1, h3]
      · simp at hs
    | castVotes p f =>
      simp only [step] at hs
      split at hs
      · rename_i hg; cases hs; simp [hg.1, h3]
      · simp at hs
    | closeVote =>
      obtain ⟨hd, hv⟩ := hh
      simp only [step] at hs
      split at hs
      · rw [hd] at hs
        split at hs
        · rename_i v hvv
          cases hs
          cases v
          · exact absurd hvv hv
          · simp
        · cases hs; simp [closeInconclusive, settleCollateral_disputed, h3]
      · simp at hs
    | challenge =>
      simp only [step] at hs
      split at hs
      · cases hs; simp [h3]
      · simp at hs
    | castChallengeVotes p f =>
      simp only [step] at hs
      split at hs
      · rename_i hg; cases hs; simp [hg.1, h3]
      · simp at hs
    | closeChallenge =>
      simp only [step] at hs
      split at hs
      · rename_i hg
        rw [hinv.digest_kept (Or.inr hg.1)] at hs
        split at hs
        · rename_i v hvv
          cases hs
          cases v
          · exact absurd hvv hh
          · simp [finalize]
        · split at hs
          · split at hs
            · rename_i d hd
              cases hs
              cases d
              · exact absurd hd h3
              · simp [finalize]
            · simp at hs
          · cases hs; simp [h3]
      · simp at hs
    | pruneSettled =>
      simp only [step] at hs
      split at hs
      · split at hs
        · rename_i d hd
          cases hs
          cases d
          · exact absurd hd h3
          · simp [finalize]
        · simp at hs
      · simp at hs
    | anomalyRequest n =>
      simp only [step] at hs
      split at hs
      · cases hs; simp only [openAudit]; split <;> simp [h3]
      · simp at hs
    | settleReward =>
      simp only [step] at hs
      split at hs
      · cases hs; exact ⟨h1, h2, h3⟩
      · simp at hs

/-- **Honest-worker theorem.** A worker that publishes its reveal in time (A1)
and against which no committee reaches a FAIL quorum (A2) never forfeits
collateral, is never slashed for this commitment and never has a miss
recorded. It can still end INCONCLUSIVE with its contribution withheld
(`break_blocking_minority_withholds_honest`). -/
theorem honest_worker_never_forfeits {K : Nat} {pol : Bool} {s : State}
    (h : HonestReachable K pol s) :
    s.forfeits = 0 ∧ s.burned = 0 ∧ s.slashBps = 0 ∧ s.misses = 0 := by
  obtain ⟨h1, h2, _⟩ := honest_inv h
  have hinv := inv_reachable h.reachable
  have hs := hinv.slash_cause h1 h2
  have hf : s.forfeits ≠ 1 := fun hf => by
    rcases hinv.forfeit_cause hf with h | h
    · exact h1 h
    · exact h2 h
  rcases hinv.acct with hc | hc | hc <;> simp_all

/-- Such a worker has the whole `K` back in every terminal state. -/
theorem honest_worker_collateral_returned {K : Nat} {pol : Bool} {s : State}
    (h : HonestReachable K pol s) (hf : s.phase.final = true) : s.released = K := by
  have h0 := honest_worker_never_forfeits h
  have hinv := inv_reachable h.reachable
  have hc := hinv.final_unlocked hf
  rcases hinv.acct with hc' | hc' | hc' <;> simp_all

instance (s : State) (e : Event) : Decidable (HonestStep s e) := by
  cases e <;> unfold HonestStep <;> infer_instance

/-- Run a trace, rejecting any step that violates (A1) or (A2). -/
def runHonest (s : State) : List Event → Option State
  | [] => some s
  | e :: es =>
    if HonestStep s e then
      match step s e with
      | some s' => runHonest s' es
      | none => none
    else none

theorem honest_of_runHonest {K : Nat} {pol : Bool} (es : List Event) :
    ∀ (s s' : State), HonestReachable K pol s → runHonest s es = some s' →
      HonestReachable K pol s' := by
  induction es with
  | nil =>
    intro s s' h hr
    simp [runHonest] at hr
    subst hr
    exact h
  | cons e es ih =>
    intro s s' h hr
    simp only [runHonest] at hr
    split at hr
    · next hh =>
      split at hr
      · next s1 hs => exact ih s1 s' (HonestReachable.step h hh hs) hr
      · simp at hr
    · simp at hr

/-- (A1) and (A2) are satisfiable: the unanimous-PASS path is honest-reachable
and ends with `K` returned. The honest-worker theorem is not vacuous. -/
theorem honest_pass_witness (K : Nat) :
    ∃ s, HonestReachable K true s ∧ s.phase = .finalPass ∧ s.released = K := by
  have h1 : tally true 7 7 0 = some true := by decide
  have h : ∃ s, runHonest (init K true)
      [.resolveSelected 7, .publishReveal, .tick, .castVotes 7 0, .tick, .closeVote,
        .tick, .tick, .pruneSettled] = some s ∧ s.phase = .finalPass ∧ s.released = K := by
    simp [runHonest, HonestStep, step, init, openAudit, Clock.next, h1, finalize,
      settleCollateral, maxAuditVotes]
  obtain ⟨s, hr, hp, hrel⟩ := h
  exact ⟨s, honest_of_runHonest _ _ _ HonestReachable.init hr, hp, hrel⟩

/-! ## 4. No reward on escape -/

/-- A commitment the VRF draw selected is paid only in `finalPass`: never from
the no-slot, committee-unavailable, INCONCLUSIVE, missing-reveal or FAIL exits.
Present-digest INCONCLUSIVE does withhold: `close_audit_vote` calls
`on_audit_inconclusive` (`lib.rs:2793`), which sets `EpochAuditInconclusive`
(`chain/pallets/rewards/src/lib.rs:2572-2612`), and settlement excludes that
task (`rewards/src/lib.rs:2026-2109`). -/
theorem no_reward_without_pass {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hsel : s.vrfSelected = true) {p : Phase} (hp : s.paidAt = some p) :
    p = .finalPass ∧ s.phase = .finalPass := by
  rcases ((inv_reachable h).paid_ok p hp).2 with hc | hc
  · simp [hc.2.1] at hsel
  · exact hc

/-- Contrapositive: outside `finalPass` a VRF-selected commitment is unpaid. -/
theorem escape_never_paid {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hsel : s.vrfSelected = true) (hph : s.phase ≠ .finalPass) : s.paidAt = none := by
  cases hp : s.paidAt with
  | none => rfl
  | some p => exact absurd (no_reward_without_pass h hsel hp).2 hph

/-- Every escape phase carries the withhold marker. -/
theorem escape_withheld {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hw : s.phase.withholds = true) : s.withheld = true :=
  (inv_reachable h).withheld_ok hw

/-- Settlement never pays a contribution that carries the marker. -/
theorem withheld_blocks_payment {s s' : State} (hw : s.withheld = true)
    (hs : step s .settleReward = some s') : s'.paidAt = none := by
  simp only [step] at hs
  split at hs
  · cases hs; rfl
  · simp at hs

/-- Any payment happened either in `clear` (never VRF-selected) or in
`finalPass`. -/
theorem paid_only_clear_or_pass {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    {p : Phase} (hp : s.paidAt = some p) :
    (p = .clear ∧ s.vrfSelected = false) ∨ (p = .finalPass ∧ s.phase = .finalPass) := by
  rcases ((inv_reachable h).paid_ok p hp).2 with hc | hc
  · exact Or.inl ⟨hc.1, hc.2.1⟩
  · exact Or.inr hc

/-- Settlement cannot run while the audit is open (`has_unresolved_audit_work`,
`lib.rs:3715-3718`). -/
theorem no_settlement_while_unresolved (s : State) (hu : s.phase.unresolved = true) :
    step s .settleReward = none := by
  simp [step, Phase.final, hu]

/-! ## 5. The TLA+ invariants

`CollateralLifecycle.tla` has no anomaly re-audit, so four of its invariants
are stated for the VRF lifecycle (`reaudited = false`); they are false of the
code otherwise (`break_reaudit_*`). `paid` is `paidAt.isSome`, `coll = "locked"`
is `collateral = some K`, `coll = "forfeited"` is `forfeits = 1`.
-/

/-- TLA+ `NoPayWhileUnresolved`. -/
theorem tla_NoPayWhileUnresolved {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hr : s.reaudited = false) (hp : s.paidAt ≠ none) : s.phase.unresolved = false := by
  have hinv := inv_reachable h
  cases hpa : s.paidAt with
  | none => exact absurd hpa hp
  | some p =>
    have := hinv.settled_final hr (hinv.paid_ok p hpa).1
    simpa [Phase.final] using this

/-- TLA+ `NoSettleWhileUnresolved`. -/
theorem tla_NoSettleWhileUnresolved {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) (hr : s.reaudited = false) (hs : s.settled = true) :
    s.phase.unresolved = false := by
  have := (inv_reachable h).settled_final hr hs
  simpa [Phase.final] using this

/-- TLA+ `FailedNeverPaid`, extended with the timeout exit `unavailable`. -/
theorem tla_FailedNeverPaid {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hr : s.reaudited = false) (hw : s.phase.withholds = true) : s.paidAt = none := by
  have hinv := inv_reachable h
  cases hp : s.paidAt with
  | none => rfl
  | some p =>
    rcases (hinv.paid_ok p hp).2 with hc | hc
    · have := hc.2.2 hr
      simp [this, Phase.withholds] at hw
    · simp [hc.2, Phase.withholds] at hw

/-- TLA+ `SilenceNotCheaper`: a missing reveal is charged at least the base
rate of a failed audit, and it also burns `K`. Stronger than the TLA+ form,
which only speaks about settled states. -/
theorem tla_SilenceNotCheaper {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hm : s.phase = .missed) : auditFailureSlashBps ≤ s.slashBps :=
  (inv_reachable h).slash_priced (Or.inr hm)

/-- Under spec 51 the miss was charged 500 bps (`spec51.cfg`); the comparison
that `tla_SilenceNotCheaper` rests on fails for that value. -/
theorem spec51_miss_was_cheaper : ¬ auditFailureSlashBps ≤ 500 := by decide

/-- TLA+ `UndecidableNotPunished`. -/
theorem tla_UndecidableNotPunished {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) (hu : s.phase = .undecided) :
    s.slashBps = 0 ∧ s.misses = 0 ∧ s.forfeits = 0 := by
  have hinv := inv_reachable h
  have h1 := hinv.slash_cause (by simp [hu]) (by simp [hu])
  have h2 : s.forfeits ≠ 1 := fun hf => by
    rcases hinv.forfeit_cause hf with h | h <;> simp [hu] at h
  rcases hinv.acct with hc | hc | hc <;> simp_all

/-- TLA+ `ProvisionalNeedsWindowOrChallenge`. -/
theorem tla_ProvisionalNeedsWindowOrChallenge {K : Nat} {pol : Bool} {s : State}
    (h : Reachable K pol s) (hf : s.phase = .finalPass ∨ s.phase = .finalFail) :
    s.via = .prune ∨ s.via = .challenge := by
  have := (inv_reachable h).via_set hf
  cases hv : s.via <;> simp_all

/-- TLA+ `SettledAtMostOnce` (`settles` is `releases + forfeits`). -/
theorem tla_SettledAtMostOnce {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s) :
    s.releases + s.forfeits ≤ 1 :=
  (exactly_once_settlement h).1

/-- TLA+ `NothingLockedAtTheEnd`. -/
theorem tla_NothingLockedAtTheEnd {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hf : s.phase.final = true) : s.collateral = none :=
  (inv_reachable h).final_unlocked hf

/-- TLA+ `LockedWhileUnresolved`, VRF lifecycle only. -/
theorem tla_LockedWhileUnresolved {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hr : s.reaudited = false) (hu : s.phase.unresolved = true) : s.collateral = some K :=
  (inv_reachable h).locked_unres hu hr

/-- TLA+ `ForfeitOnlyForOwnFault`, VRF lifecycle only. The left-to-right half
holds without the restriction (`forfeiture_only_for_cause`). -/
theorem tla_ForfeitOnlyForOwnFault {K : Nat} {pol : Bool} {s : State} (h : Reachable K pol s)
    (hr : s.reaudited = false) :
    s.forfeits = 1 ↔ (s.phase = .finalFail ∨ s.phase = .missed) :=
  ⟨(inv_reachable h).forfeit_cause, (inv_reachable h).fault_forfeits hr⟩

/-! ## 6. Breaks

Each theorem below exhibits a concrete trace of the model. "Code-cited" breaks
follow transitions whose every step cites the Rust; "model-level" ones depend
on an ordering or an off-chain behaviour that this file does not verify, and
say so.

The transition function has no input for whether the training really ran:
`step` reads votes, digests and clocks only. So every trace below is available
whatever the worker actually did. That is the formal content of "the committee
is trusted".
-/

/-! ### 6.1 Committee collusion and the challenge path -/

/-- A coalition of at least a quorum that votes FAIL decides FAIL, whatever
the other members reveal. -/
theorem coalition_forces_fail {n c p : Nat} (hq : threshold n ≤ c) (hpc : p + c ≤ n) :
    tally true n p c = some false := by
  have := threshold_majority n
  exact tally_fail (by omega) hq

/-- A coalition of at least a quorum that votes PASS decides PASS, whatever
the other members reveal. -/
theorem coalition_forces_pass {n c : Nat} (f : Nat) (hq : threshold n ≤ c) :
    tally true n c f = some true :=
  tally_pass f hq

/-- `b` members that stay silent block every verdict once fewer than a quorum
remain. Silence is free: only commit-without-reveal is slashed
(`lib.rs:2679-2687`, `lib.rs:2507-2515`). -/
theorem blocking_minority {n b p f : Nat} (d : Bool) (hb : n < b + threshold n)
    (hpf : p + f + b ≤ n) : tally d n p f = none :=
  tally_none d (by omega) (by omega)

/-- 3 of 7 block the base committee; 5 of 14 block the challenge committee. -/
theorem blocking_sizes : 7 < 3 + threshold 7 ∧ 14 < 5 + threshold 14 := by decide

/-- **Break (collusion, FAIL).** For every committee size `n` and every
coalition of `c ≥ threshold n` members: a worker that published its reveal in
time is finalized FAIL, loses the whole `K`, is slashed and is not paid, if
nobody challenges within the window. Code-cited. -/
theorem break_collusion_fail_honest (K n c : Nat) (hn : n ≤ maxAuditVotes)
    (hq : threshold n ≤ c) (hc : c ≤ n) :
    ∃ s, run (init K true)
        [.resolveSelected n, .publishReveal, .tick, .castVotes 0 c, .tick, .closeVote,
          .tick, .tick, .pruneSettled] = some s
      ∧ s.phase = .finalFail ∧ s.forfeits = 1 ∧ s.burned = K ∧ s.released = 0
      ∧ s.slashBps = auditFailureSlashBps ∧ s.withheld = true := by
  have hpos : 0 < n := by have := threshold_pos n; omega
  have ht : tally true n 0 c = some false := coalition_forces_fail hq (by omega)
  simp [run, step, init, openAudit, hn, hpos, hc, Clock.next, ht, finalize, settleCollateral]

/-- **Break (collusion, PASS).** The same coalition voting PASS finalizes PASS
for any published digest: `K` is returned, nothing is slashed and the
contribution is paid. Code-cited. -/
theorem break_collusion_pass_fabricator (K n c : Nat) (hn : n ≤ maxAuditVotes)
    (hq : threshold n ≤ c) (hc : c ≤ n) :
    ∃ s, run (init K true)
        [.resolveSelected n, .publishReveal, .tick, .castVotes c 0, .tick, .closeVote,
          .tick, .tick, .pruneSettled, .settleReward] = some s
      ∧ s.phase = .finalPass ∧ s.forfeits = 0 ∧ s.released = K ∧ s.burned = 0
      ∧ s.slashBps = 0 ∧ s.paidAt = some .finalPass := by
  have hpos : 0 < n := by have := threshold_pos n; omega
  have ht : tally true n c 0 = some true := coalition_forces_pass 0 hq
  simp [run, step, init, openAudit, hn, hpos, hc, Clock.next, ht, finalize, settleCollateral,
    Phase.final, Phase.unresolved]

/-- What the fraud-proof path does when it works: a bonded verifier other than
the worker challenges inside the window, 14 verifiers disjoint from the base
committee exist, and 10 of them vote the other way. The base FAIL of a
5-of-7 coalition is overturned and `K` is returned. -/
theorem challenge_can_overturn (K : Nat) :
    ∃ s, run (init K true)
        [.resolveSelected 7, .publishReveal, .tick, .castVotes 0 5, .tick, .closeVote,
          .challenge, .tick, .castChallengeVotes 10 0, .tick, .closeChallenge] = some s
      ∧ s.phase = .finalPass ∧ s.via = .challenge ∧ s.released = K ∧ s.burned = 0
      ∧ s.slashBps = 0 := by
  have h1 : tally true 7 0 5 = some false := by decide
  have h2 : tally true 14 10 0 = some true := by decide
  simp [run, step, init, openAudit, Clock.next, h1, h2, finalize, settleCollateral,
    maxAuditVotes, maxChallengeAttempts, challengeTarget_seven]

/-- **Break (challenge blocked).** An honest challenger is not enough. If 5 of
the 14 second-opinion members stay silent in each of the two allowed attempts,
both attempts are INCONCLUSIVE and the colluding base FAIL becomes final
(`lib.rs:2583-2597`): `K` is burned. The silent members are not slashed.
Code-cited. -/
theorem break_challenge_blocked (K : Nat) :
    ∃ s, run (init K true)
        [.resolveSelected 7, .publishReveal, .tick, .castVotes 0 5, .tick, .closeVote,
          .challenge, .tick, .castChallengeVotes 9 0, .tick, .closeChallenge,
          .challenge, .tick, .castChallengeVotes 9 0, .tick, .closeChallenge] = some s
      ∧ s.phase = .finalFail ∧ s.via = .challenge ∧ s.forfeits = 1 ∧ s.burned = K
      ∧ s.slashBps = auditFailureSlashBps := by
  have h1 : tally true 7 0 5 = some false := by decide
  have h2 : tally true 14 9 0 = none := by decide
  simp [run, step, init, openAudit, Clock.next, h1, h2, finalize, settleCollateral,
    maxAuditVotes, maxChallengeAttempts, challengeTarget_seven]

/-- **Break (blocking minority).** `b` silent members with `n < b + threshold n`
(3 of 7) make any audit INCONCLUSIVE even when every other member votes PASS.
The worker gets `K` back but its contribution is withheld and never paid.
No one is penalised. Code-cited. -/
theorem break_blocking_minority_withholds_honest (K n b : Nat) (hn : n ≤ maxAuditVotes)
    (hpos : 0 < n) (hbn : b ≤ n) (hb : n < b + threshold n) :
    ∃ s, run (init K true)
        [.resolveSelected n, .publishReveal, .tick, .castVotes (n - b) 0, .tick, .closeVote,
          .settleReward] = some s
      ∧ s.phase = .undecided ∧ s.released = K ∧ s.slashBps = 0 ∧ s.withheld = true
      ∧ s.settled = true ∧ s.paidAt = none := by
  have ht : tally true n (n - b) 0 = none := blocking_minority true hb (by omega)
  have hle : n - b ≤ n := by omega
  simp [run, step, init, openAudit, hn, hpos, hle, Clock.next, ht, closeInconclusive,
    settleCollateral, Phase.final, Phase.unresolved]

/-! ### 6.2 A penalty-free exit for a worker that withholds its evidence

`commit_audit_reveal` accepts any non-zero 32-byte digest (`lib.rs:3191-3194`).
The reference verifier abstains when it cannot load the envelope behind the
digest: the PoTT auditor returns INCONCLUSIVE for a missing reveal
(`fl/flchain_fl/transcript_audit.py:334-346`: "abstain, never slash and never
PASS"), so does the DP evaluator (`fl/flchain_fl/audit_committee.py:313-317`),
and an INCONCLUSIVE result skips the commit (`audit_committee.py:935-947`), so
the member neither commits nor reveals. `close_audit_vote` then finds a
present digest and no quorum: INCONCLUSIVE, `K` released, no penalty
(`lib.rs:2713-2722`, `lib.rs:2794`). The abstention rule is an off-chain
behaviour taken here as a hypothesis (the tallies are the parameters `p`, `f`).
-/

/-- **Break (digest then silence).** For every committee size and every
sub-quorum tally, a selected worker that only publishes a digest leaves the
audit with the whole `K`, no slash and no miss recorded. It loses that one
contribution. Nothing in the trace depends on the worker having trained. -/
theorem break_present_digest_no_quorum_exit (K n p f : Nat) (hn : n ≤ maxAuditVotes)
    (hpos : 0 < n) (hpf : p + f ≤ n) (hp : p < threshold n) (hf : f < threshold n) :
    ∃ s, run (init K true)
        [.resolveSelected n, .publishReveal, .tick, .castVotes p f, .tick, .closeVote] = some s
      ∧ s.phase = .undecided ∧ s.released = K ∧ s.burned = 0 ∧ s.forfeits = 0
      ∧ s.slashBps = 0 ∧ s.misses = 0 ∧ s.withheld = true := by
  have ht : tally true n p f = none := tally_none true hp hf
  simp [run, step, init, openAudit, hn, hpos, hpf, Clock.next, ht, closeInconclusive,
    settleCollateral]

/-- The other branch of the same strategy: not selected, paid, `K` returned. -/
theorem unselected_is_paid (K : Nat) :
    ∃ s, run (init K true) [.resolveNotSelected, .settleReward] = some s
      ∧ s.paidAt = some .clear ∧ s.released = K ∧ s.burned = 0 ∧ s.slashBps = 0 := by
  simp [run, step, init, settleCollateral, Phase.final, Phase.unresolved]

/-- Reward per commitment that this strategy collects in expectation, with no
collateral or bond ever at risk: `(1 - P) * R = 75` at the runtime constants.
ADR 0084 prices `K` on the premise that a selected fabricator forfeits it; the
two theorems above show a selected fabricator can instead leave with `K`. The
economic consequence belongs to the economics slice. -/
theorem withhold_strategy_expected_reward :
    (bpsDenom - auditProbabilityBps) * baseRewardPerCommitment / bpsDenom = 75 := by decide

/-! ### 6.3 Collateral locked for good on a task without an audit policy

`retry_audit_committee` checks `AuditPolicySnapshots` (`lib.rs:3130-3133`)
before it reaches the timeout branch (`lib.rs:3144`). `schedule_audit` drops a
failed snapshot silently (`lib.rs:4268`), and a snapshot needs a task or
default policy (`lib.rs:3300-3325`). Submission requires a policy only under
`RequireTranscript` (`lib.rs:1742-1746`). The pallet's default genesis and the
development and local chain specs have neither (`lib.rs:1571-1581`,
`chain/node/src/chain_spec.rs:260-269`, `320-327`); the public testnet patch
sets both (`chain_spec.rs:890-898`). No extrinsic creates a default policy
after genesis, and a task policy can only be assigned while the task is still
Pending (`lib.rs:2893-2897`). The pending audit itself is removed only by
`remove_pending_audit` (`lib.rs:3381`), whose three callers are the verdict,
INCONCLUSIVE and timeout paths (`lib.rs:3418`, `2819`, `3152`).
-/

theorem stuck_step {K : Nat} {s s' : State} {e : Event}
    (hph : s.phase = .noCommittee) (hpol : s.policy = false) (hc : s.collateral = some K)
    (hset : s.settled = false) (hs : step s e = some s') :
    s'.phase = .noCommittee ∧ s'.policy = false ∧ s'.collateral = some K
      ∧ s'.settled = false := by
  cases e <;> simp [step, hph, hpol, Phase.final, Phase.unresolved] at hs
  subst hs
  simp [hc, hset]

theorem stuck_run {K : Nat} (es : List Event) : ∀ (s s' : State),
    s.phase = .noCommittee → s.policy = false → s.collateral = some K → s.settled = false →
    run s es = some s' →
    s'.phase = .noCommittee ∧ s'.collateral = some K ∧ s'.settled = false := by
  induction es with
  | nil =>
    intro s s' hph _ hc hset hr
    simp [run] at hr
    subst hr
    exact ⟨hph, hc, hset⟩
  | cons e es ih =>
    intro s s' hph hpol hc hset hr
    simp only [run] at hr
    split at hr
    · next s1 hs =>
      obtain ⟨h1, h2, h3, h4⟩ := stuck_step hph hpol hc hset hs
      exact ih s1 s' h1 h2 h3 h4 hr
    · simp at hr

/-- **Break (permanent lock).** On a task without an audit policy, once the
VRF draw selects a commitment, no sequence of events of any kind (cranks,
worker, verifiers, time) ever releases its collateral, resolves its audit or
settles its reward. Code-cited; scoped to chains or tasks with no audit
policy, which production genesis excludes. -/
theorem break_no_policy_locks_forever (K n : Nat) (hn : n ≤ maxAuditVotes)
    (es : List Event) (s : State)
    (h : run (init K false) (.resolveSelected n :: es) = some s) :
    s.phase = .noCommittee ∧ s.collateral = some K ∧ s.settled = false := by
  simp only [run] at h
  split at h
  · next s1 hs =>
    simp [step, init, openAudit, hn] at hs
    subst hs
    exact stuck_run es _ s rfl rfl rfl rfl h
  · simp at h

/-! ### 6.4 An anomaly re-audit runs without collateral

A commitment that was not selected has its `K` released by the hook
(`lib.rs:3787-3797`). The aggregation anomaly gate can later schedule an audit
of the same key (`lib.rs:4175-4221`); that path never calls
`lock_commitment_collateral`. The audit then runs with an empty
`CommitmentCollaterals` entry and `settle_commitment_collateral` is a no-op
(`lib.rs:3624-3626`). ADR 0084 says "its own final FAIL or missing reveal
forfeits (burns) K"; on this path it does not. The bond slash through the
rewards observer still applies. Reachability needs the anomaly gate to fire,
which `docs/OPEN_ISSUES_2026-11-12.md` §6 reports as unreachable while every
shard has exactly 3 workers and `MinRobustCohort = 5`; that claim is not
checked here.
-/

/-- **Break (FAIL without forfeiture).** Code-cited, conditional on the anomaly
gate firing. -/
theorem break_reaudit_fail_keeps_collateral (K : Nat) :
    ∃ s, run (init K true)
        [.resolveNotSelected, .anomalyRequest 7, .publishReveal, .tick, .castVotes 0 5,
          .tick, .closeVote, .tick, .tick, .pruneSettled] = some s
      ∧ s.phase = .finalFail ∧ s.reaudited = true ∧ s.forfeits = 0 ∧ s.burned = 0
      ∧ s.released = K := by
  have h1 : tally true 7 0 5 = some false := by decide
  simp [run, step, init, openAudit, Clock.next, h1, finalize, settleCollateral, maxAuditVotes]

/-- **Break (missing reveal without forfeiture).** Same path, worker silent. -/
theorem break_reaudit_missing_reveal_keeps_collateral (K : Nat) :
    ∃ s, run (init K true)
        [.resolveNotSelected, .anomalyRequest 7, .tick, .tick, .closeVote] = some s
      ∧ s.phase = .missed ∧ s.forfeits = 0 ∧ s.burned = 0 ∧ s.released = K := by
  have h1 : tally false 7 0 0 = none := by decide
  simp [run, step, init, openAudit, Clock.next, h1, closeInconclusive, settleCollateral,
    maxAuditVotes]

/-- TLA+ `LockedWhileUnresolved` is false of the code on this path: an open
audit with nothing reserved. -/
theorem break_reaudit_unlocked_while_unresolved (K : Nat) :
    ∃ s, run (init K true) [.resolveNotSelected, .anomalyRequest 7] = some s
      ∧ s.phase.unresolved = true ∧ s.collateral = none := by
  simp [run, step, init, openAudit, settleCollateral, maxAuditVotes, Phase.unresolved]

/-- **Model-level observation.** If rewards settlement runs between the hook
and the anomaly request, the contribution is already paid when the re-audit
ends FAIL. The model allows that order; whether the rewards and aggregation
pallets allow it (settlement of an epoch before its aggregation round passed
the anomaly gate) is not verified here. -/
theorem obs_paid_then_reaudit_fail (K : Nat) :
    ∃ s, run (init K true)
        [.resolveNotSelected, .settleReward, .anomalyRequest 7, .publishReveal, .tick,
          .castVotes 0 5, .tick, .closeVote, .tick, .tick, .pruneSettled] = some s
      ∧ s.phase = .finalFail ∧ s.paidAt = some .clear ∧ s.released = K ∧ s.burned = 0 := by
  have h1 : tally true 7 0 5 = some false := by decide
  simp [run, step, init, openAudit, Clock.next, h1, finalize, settleCollateral, maxAuditVotes,
    Phase.final, Phase.unresolved]

/-! ### 6.5 An honest worker that misses the commit window loses `K` -/

/-- A first reveal is rejected once the commit phase is over
(`lib.rs:3226-3231`). -/
theorem late_reveal_rejected (s : State) (hc : s.clock ≠ .early) :
    step s .publishReveal = none := by
  simp [step, hc]

/-- **Model-level observation (liveness of the worker).** A worker whose
`commit_audit_reveal` does not land within the commit phase (100 blocks after
the draw; offline, or its transaction not included) is closed as a missing
reveal: `K` burned, slash and miss recorded, even if all `n` members voted
PASS. By design this is attributed to the worker (`lib.rs:2702-2714`); (A1)
in the honest-worker theorem is exactly the assumption that rules it out. -/
theorem obs_missed_commit_window_forfeits (K n : Nat) (hn : n ≤ maxAuditVotes)
    (hpos : 0 < n) :
    ∃ s, run (init K true)
        [.resolveSelected n, .tick, .castVotes n 0, .tick, .closeVote] = some s
      ∧ s.phase = .missed ∧ s.forfeits = 1 ∧ s.burned = K
      ∧ s.slashBps = missedAuditRevealSlashBps ∧ s.misses = 1 := by
  have ht : tally false n n 0 = none := tally_no_digest n n 0
  simp [run, step, init, openAudit, hn, hpos, Clock.next, ht, closeInconclusive,
    settleCollateral]

/-! ## Concrete traces for the main paths (`K = 900`, the `C = 0` collateral) -/

/-- What an observer sees: phase, released, burned, slash bps, payment. -/
def summary (s : State) : Phase × Nat × Nat × Nat × Option Phase :=
  (s.phase, s.released, s.burned, s.slashBps, s.paidAt)

/-- Not selected: released by the hook, then paid. -/
example : (run (init 900 true) [.resolveNotSelected, .settleReward]).map summary
    = some (.clear, 900, 0, 0, some .clear) := by decide

/-- Selected, 7/7 PASS, window expires, pruned: released and paid. -/
example : (run (init 900 true)
    [.resolveSelected 7, .publishReveal, .tick, .castVotes 7 0, .tick, .closeVote,
      .tick, .tick, .pruneSettled, .settleReward]).map summary
    = some (.finalPass, 900, 0, 0, some .finalPass) := by decide

/-- Selected, 5 FAIL of 7, window expires, pruned: burned, slashed, unpaid. -/
example : (run (init 900 true)
    [.resolveSelected 7, .publishReveal, .tick, .castVotes 2 5, .tick, .closeVote,
      .tick, .tick, .pruneSettled, .settleReward]).map summary
    = some (.finalFail, 0, 900, 1000, none) := by decide

/-- Selected, no reveal published: burned, slashed, unpaid. -/
example : (run (init 900 true)
    [.resolveSelected 7, .tick, .tick, .closeVote, .settleReward]).map summary
    = some (.missed, 0, 900, 1000, none) := by decide

/-- Selected, no committee, two failed retries, horizon passes, timeout:
released, no penalty, unpaid. -/
example : (run (init 900 true)
    [.resolveSelected 0, .retryCommittee 0, .tick, .retryCommittee 0, .tick, .retryTimeout,
      .settleReward]).map summary
    = some (.unavailable, 900, 0, 0, none) := by decide

/-- Selected, no committee at first, a later retry draws one, then PASS. -/
example : (run (init 900 true)
    [.resolveSelected 0, .tick, .retryCommittee 7, .publishReveal, .tick, .castVotes 5 0,
      .tick, .closeVote, .tick, .tick, .pruneSettled, .settleReward]).map summary
    = some (.finalPass, 900, 0, 0, some .finalPass) := by decide

/-- Selected but no audit slot: released, unpaid. -/
example : (run (init 900 true) [.resolveNoSlot, .settleReward]).map summary
    = some (.dropped, 900, 0, 0, none) := by decide

/-- Present digest, 4 PASS of 7 (no quorum): released, no penalty, unpaid. -/
example : (run (init 900 true)
    [.resolveSelected 7, .publishReveal, .tick, .castVotes 4 0, .tick, .closeVote,
      .settleReward]).map summary
    = some (.undecided, 900, 0, 0, none) := by decide

/-- A third challenge is refused; the timeout crank is refused while a
committee exists; settlement is refused while the audit is open. -/
example : run (init 900 true)
    [.resolveSelected 7, .publishReveal, .tick, .castVotes 5 0, .tick, .closeVote,
      .challenge, .tick, .tick, .closeChallenge, .challenge, .tick, .tick, .closeChallenge,
      .challenge] = none := by decide
example : run (init 900 true) [.resolveSelected 7, .tick, .tick, .retryTimeout] = none := by
  decide
example : run (init 900 true) [.resolveSelected 7, .settleReward] = none := by decide

/-!
## TLA+ to Lean mapping

`CollateralLifecycle.tla` / `collateral.cfg` (the `.cfg` lists 10 invariants;
`docs/OPEN_ISSUES_2026-11-12.md` says 11):

| TLA+ invariant | Lean theorem | scope |
|---|---|---|
| `NoPayWhileUnresolved` | `tla_NoPayWhileUnresolved` | `reaudited = false` |
| `NoSettleWhileUnresolved` | `tla_NoSettleWhileUnresolved` | `reaudited = false` |
| `FailedNeverPaid` | `tla_FailedNeverPaid` | `reaudited = false`; also `escape_never_paid` for VRF-selected, unrestricted |
| `SilenceNotCheaper` | `tla_SilenceNotCheaper` | all reachable states |
| `UndecidableNotPunished` | `tla_UndecidableNotPunished` | all reachable states |
| `ProvisionalNeedsWindowOrChallenge` | `tla_ProvisionalNeedsWindowOrChallenge` | all reachable states |
| `SettledAtMostOnce` | `tla_SettledAtMostOnce` | all reachable states |
| `NothingLockedAtTheEnd` | `tla_NothingLockedAtTheEnd` | all reachable states |
| `LockedWhileUnresolved` | `tla_LockedWhileUnresolved` | `reaudited = false`; false otherwise (`break_reaudit_unlocked_while_unresolved`) |
| `ForfeitOnlyForOwnFault` | `tla_ForfeitOnlyForOwnFault` | iff for `reaudited = false`; `=>` unrestricted (`forfeiture_only_for_cause`); `<=` false otherwise (`break_reaudit_fail_keeps_collateral`) |

`AuditLifecycle.tla` (`spec51.cfg`, `spec52.cfg`) has the first six of these
and no others. `spec51_miss_was_cheaper` records why `spec51.cfg` fails.

Where the TLA+ and the Rust differ:

* the TLA+ has no committee-unavailable timeout: `noCommittee` can only move to
  `voting`. The Lean model adds `retryTimeout` and the terminal `unavailable`;
* the TLA+ has no anomaly re-audit (`anomalyRequest` here);
* the TLA+ lets the worker publish its reveal at any time during `voting`; the
  Rust only before the commit deadline;
* the TLA+ has no notion of a task without an audit policy;
* the TLA+ checks safety invariants only, so it says nothing about exits.

## What this model does not cover

* One commitment in isolation. No interaction between commitments, no bound
  on the worker's free balance, no shared `flcollat` bucket: the named reserve
  is per account, the per-key amount lives in `CommitmentCollaterals`.
* `slash_reserved_named` / `unreserve_named` return values are discarded
  (`lib.rs:3629`, `lib.rs:3638`); conservation assumes both move the full
  amount. DPoS reserves, unreserves and slashes stake through the UNNAMED
  reserve of the same `Balances` currency
  (`chain/pallets/dpos/src/lib.rs:504`, `662`, `903`;
  `chain/runtime/src/lib.rs:507`), and an unnamed `slash_reserved` reduces the
  account's whole reserved balance, named parts included (pallet-balances
  46.0.0 `impl_currency.rs:639-669`). For an account that is both a DPoS
  staker and a worker, `K` is isolated from DPoS only as long as DPoS never
  slashes or releases more than its own share; the DPoS code notes its tracked
  amounts can exceed the real reserve by rounding (`dpos/src/lib.rs:497-503`).
  Not modelled and not shown to be exploitable.
* Time is three clock ticks per phase, not block numbers. Deadlines, the
  805-block horizon and the 600-block window are not compared with each other.
* Committee members are counted, not identified: disjointness of the challenge
  committee, the pool size needed to draw it, verifier bonds and verifier
  slashes (missed reveal, wrong verdict, failed challenge) are not modelled.
  Commit and reveal are one event.
* The slash is the base rate only; escalation per prior offence, the 80% cap
  and merging of same-epoch failures are not modelled. A FAIL slash is charged
  at finalization here; the runtime charges it at settlement or, for a late
  verdict, at once (`chain/pallets/rewards/src/lib.rs:2524-2562`).
* The reward is a boolean. The withhold marker is keyed by
  `(task, epoch, worker)`, not by shard, so one withheld shard withholds the
  worker's whole task contribution for that epoch; the quality factor and the
  16-task overflow path (`rewards/src/lib.rs:1777-1781`, `2038-2060`) are not
  modelled. `on_audit_inconclusive` is a no-op once the task epoch is settled
  (`rewards/src/lib.rs:2579-2581`).
* `finalize_audit` failing on a full `AuditResults` buffer (L4), pruning of
  commitments and results, and the legacy immediate-audit branch at submission
  (`lib.rs:1816-1825`) are not modelled.
* An anomaly request that arrives before the delayed draw resolved keeps `K`
  reserved (`lib.rs:3762-3769`); the model only has the request after
  `clear`/`dropped`.
* Whether a verdict is CORRECT is outside the model. PoTT detection
  probability, epsilon, and what verifiers do off chain enter only as the vote
  counts.
-/

#print axioms exactly_once_settlement
#print axioms token_conservation
#print axioms terminal_unlocked
#print axioms crank_exit
#print axioms selecting_resolves
#print axioms forfeiture_only_for_cause
#print axioms honest_worker_never_forfeits
#print axioms honest_worker_collateral_returned
#print axioms honest_pass_witness
#print axioms no_reward_without_pass
#print axioms escape_never_paid
#print axioms tla_NoPayWhileUnresolved
#print axioms tla_NoSettleWhileUnresolved
#print axioms tla_FailedNeverPaid
#print axioms tla_SilenceNotCheaper
#print axioms tla_UndecidableNotPunished
#print axioms tla_ProvisionalNeedsWindowOrChallenge
#print axioms tla_SettledAtMostOnce
#print axioms tla_NothingLockedAtTheEnd
#print axioms tla_LockedWhileUnresolved
#print axioms tla_ForfeitOnlyForOwnFault
#print axioms break_collusion_fail_honest
#print axioms break_collusion_pass_fabricator
#print axioms challenge_can_overturn
#print axioms break_challenge_blocked
#print axioms break_blocking_minority_withholds_honest
#print axioms break_present_digest_no_quorum_exit
#print axioms break_no_policy_locks_forever
#print axioms break_reaudit_fail_keeps_collateral
#print axioms break_reaudit_missing_reveal_keeps_collateral
#print axioms break_reaudit_unlocked_while_unresolved
#print axioms obs_paid_then_reaudit_fail
#print axioms obs_missed_commit_window_forfeits

end FlchainFormal.Lifecycle
