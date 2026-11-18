---- MODULE AuditLifecycle ----
EXTENDS Naturals

CONSTANTS MissSlash, FailSlash, MaxAttempts

VARIABLES phase, digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia

vars == <<phase, digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

Unresolved == phase \in {"selecting", "noCommittee", "voting", "provisional", "challenged"}
Final == phase \in {"clear", "finalPass", "finalFail", "undecided", "missed"}

Init ==
  /\ phase = "selecting"
  /\ digest = FALSE
  /\ windowOpen = FALSE
  /\ attempts = 0
  /\ disputed = "none"
  /\ slash = 0
  /\ paid = FALSE
  /\ settled = FALSE
  /\ resolvedVia = "none"

NotSelected ==
  /\ phase = "selecting"
  /\ phase' = "clear"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

SelectedWithCommittee ==
  /\ phase \in {"selecting", "noCommittee"}
  /\ phase' = "voting"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

SelectedNoCommittee ==
  /\ phase = "selecting"
  /\ phase' = "noCommittee"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

WorkerPublishesReveal ==
  /\ phase = "voting"
  /\ ~digest
  /\ digest' = TRUE
  /\ UNCHANGED <<phase, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

CloseNoDigest ==
  /\ phase = "voting"
  /\ ~digest
  /\ phase' = "missed"
  /\ slash' = slash + MissSlash
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, paid, settled, resolvedVia>>

CloseNoQuorum ==
  /\ phase = "voting"
  /\ digest
  /\ phase' = "undecided"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia>>

CloseWithVerdict(v) ==
  /\ phase = "voting"
  /\ digest
  /\ phase' = "provisional"
  /\ disputed' = v
  /\ windowOpen' = TRUE
  /\ UNCHANGED <<digest, attempts, slash, paid, settled, resolvedVia>>

ClosePass == CloseWithVerdict("pass")
CloseFail == CloseWithVerdict("fail")

WindowExpires ==
  /\ phase = "provisional"
  /\ windowOpen
  /\ windowOpen' = FALSE
  /\ UNCHANGED <<phase, digest, attempts, disputed, slash, paid, settled, resolvedVia>>

Prune ==
  /\ phase = "provisional"
  /\ ~windowOpen
  /\ phase' = IF disputed = "pass" THEN "finalPass" ELSE "finalFail"
  /\ resolvedVia' = "prune"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled>>

Challenge ==
  /\ phase = "provisional"
  /\ windowOpen
  /\ attempts < MaxAttempts
  /\ phase' = "challenged"
  /\ attempts' = attempts + 1
  /\ UNCHANGED <<digest, windowOpen, disputed, slash, paid, settled, resolvedVia>>

ChallengeDecides(v) ==
  /\ phase = "challenged"
  /\ phase' = IF v = "pass" THEN "finalPass" ELSE "finalFail"
  /\ resolvedVia' = "challenge"
  /\ windowOpen' = FALSE
  /\ UNCHANGED <<digest, attempts, disputed, slash, paid, settled>>

ChallengeUndecided ==
  /\ phase = "challenged"
  /\ IF attempts >= MaxAttempts
       THEN /\ phase' = IF disputed = "pass" THEN "finalPass" ELSE "finalFail"
            /\ resolvedVia' = "challenge"
            /\ windowOpen' = FALSE
       ELSE /\ phase' = "provisional"
            /\ windowOpen' = TRUE
            /\ UNCHANGED resolvedVia
  /\ UNCHANGED <<digest, attempts, disputed, slash, paid, settled>>

Settle ==
  /\ Final
  /\ ~settled
  /\ settled' = TRUE
  /\ paid' = (phase \in {"clear", "finalPass"})
  /\ slash' = IF phase = "finalFail" THEN slash + FailSlash ELSE slash
  /\ UNCHANGED <<phase, digest, windowOpen, attempts, disputed, resolvedVia>>

Done ==
  /\ Final
  /\ settled
  /\ UNCHANGED vars

Next ==
  \/ NotSelected \/ SelectedWithCommittee \/ SelectedNoCommittee
  \/ WorkerPublishesReveal \/ CloseNoDigest \/ CloseNoQuorum
  \/ ClosePass \/ CloseFail
  \/ WindowExpires \/ Prune \/ Challenge
  \/ ChallengeDecides("pass") \/ ChallengeDecides("fail") \/ ChallengeUndecided
  \/ Settle \/ Done

Spec == Init /\ [][Next]_vars

NoPayWhileUnresolved == paid => ~Unresolved
NoSettleWhileUnresolved == settled => ~Unresolved
FailedNeverPaid == phase \in {"finalFail", "missed", "undecided"} => ~paid
SilenceNotCheaper == (phase = "missed" /\ settled) => slash >= FailSlash
UndecidableNotPunished == phase = "undecided" => slash = 0
ProvisionalNeedsWindowOrChallenge == phase \in {"finalPass", "finalFail"} => resolvedVia \in {"prune", "challenge"}
====
