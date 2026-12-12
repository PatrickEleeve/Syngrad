---- MODULE CollateralLifecycle ----
EXTENDS Naturals

CONSTANTS MissSlash, FailSlash, MaxAttempts

VARIABLES phase, digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, coll, settles, anomalyUsed

vars == <<phase, digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, coll, settles, anomalyUsed>>
Release == coll' = "released" /\ settles' = settles + 1
Forfeit == coll' = "forfeited" /\ settles' = settles + 1
Keep == UNCHANGED <<coll, settles>>

Unresolved == phase \in {"selecting", "noCommittee", "voting", "provisional", "challenged"}
Final == phase \in {"clear", "dropped", "finalPass", "finalFail", "undecided", "missed"}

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
  /\ coll = "locked"
  /\ settles = 0
  /\ anomalyUsed = FALSE

NotSelected ==
  /\ Release
  /\ phase = "selecting"
  /\ phase' = "clear"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

SelectedWithCommittee ==
  /\ Keep
  /\ phase \in {"selecting", "noCommittee"}
  /\ phase' = "voting"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

SelectedNoCommittee ==
  /\ Keep
  /\ phase = "selecting"
  /\ phase' = "noCommittee"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

CommitteeTimeout ==
  /\ phase = "noCommittee"
  /\ phase' = "undecided"
  /\ Release
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

AnomalyReaudit ==
  /\ phase = "clear"
  /\ ~settled
  /\ ~anomalyUsed
  /\ phase' = "noCommittee"
  /\ coll' = "locked"
  /\ anomalyUsed' = TRUE
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, settles>>

WorkerPublishesReveal ==
  /\ Keep
  /\ phase = "voting"
  /\ ~digest
  /\ digest' = TRUE
  /\ UNCHANGED <<phase, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

CloseNoDigest ==
  /\ Forfeit
  /\ phase = "voting"
  /\ ~digest
  /\ phase' = "missed"
  /\ slash' = slash + MissSlash
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, paid, settled, resolvedVia, anomalyUsed>>

CloseNoQuorum ==
  /\ Release
  /\ phase = "voting"
  /\ digest
  /\ phase' = "undecided"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

CloseWithVerdict(v) ==
  /\ Keep
  /\ phase = "voting"
  /\ digest
  /\ phase' = "provisional"
  /\ disputed' = v
  /\ windowOpen' = TRUE
  /\ UNCHANGED <<digest, attempts, slash, paid, settled, resolvedVia, anomalyUsed>>

ClosePass == CloseWithVerdict("pass")
CloseFail == CloseWithVerdict("fail")

WindowExpires ==
  /\ Keep
  /\ phase = "provisional"
  /\ windowOpen
  /\ windowOpen' = FALSE
  /\ UNCHANGED <<phase, digest, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

Prune ==
  /\ IF disputed = "pass" THEN Release ELSE Forfeit
  /\ phase = "provisional"
  /\ ~windowOpen
  /\ phase' = IF disputed = "pass" THEN "finalPass" ELSE "finalFail"
  /\ resolvedVia' = "prune"
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, anomalyUsed>>

Challenge ==
  /\ Keep
  /\ phase = "provisional"
  /\ windowOpen
  /\ attempts < MaxAttempts
  /\ phase' = "challenged"
  /\ attempts' = attempts + 1
  /\ UNCHANGED <<digest, windowOpen, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

ChallengeDecides(v) ==
  /\ IF v = "pass" THEN Release ELSE Forfeit
  /\ phase = "challenged"
  /\ phase' = IF v = "pass" THEN "finalPass" ELSE "finalFail"
  /\ resolvedVia' = "challenge"
  /\ windowOpen' = FALSE
  /\ UNCHANGED <<digest, attempts, disputed, slash, paid, settled, anomalyUsed>>

ChallengeUndecided ==
  /\ phase = "challenged"
  /\ IF attempts >= MaxAttempts
       THEN /\ phase' = IF disputed = "pass" THEN "finalPass" ELSE "finalFail"
            /\ IF disputed = "pass" THEN Release ELSE Forfeit
            /\ resolvedVia' = "challenge"
            /\ windowOpen' = FALSE
       ELSE /\ phase' = "provisional"
            /\ Keep
            /\ windowOpen' = TRUE
            /\ UNCHANGED resolvedVia
  /\ UNCHANGED <<digest, attempts, disputed, slash, paid, settled, anomalyUsed>>

Settle ==
  /\ Keep
  /\ Final
  /\ ~settled
  /\ settled' = TRUE
  /\ paid' = (phase \in {"clear", "finalPass"})
  /\ slash' = IF phase = "finalFail" THEN slash + FailSlash ELSE slash
  /\ UNCHANGED <<phase, digest, windowOpen, attempts, disputed, resolvedVia, anomalyUsed>>

SelectedNoSlot ==
  /\ phase = "selecting"
  /\ phase' = "dropped"
  /\ Release
  /\ UNCHANGED <<digest, windowOpen, attempts, disputed, slash, paid, settled, resolvedVia, anomalyUsed>>

Done ==
  /\ Final
  /\ settled
  /\ UNCHANGED vars

Next ==
  \/ NotSelected \/ SelectedNoSlot \/ SelectedWithCommittee \/ SelectedNoCommittee
  \/ CommitteeTimeout \/ AnomalyReaudit
  \/ WorkerPublishesReveal \/ CloseNoDigest \/ CloseNoQuorum
  \/ ClosePass \/ CloseFail
  \/ WindowExpires \/ Prune \/ Challenge
  \/ ChallengeDecides("pass") \/ ChallengeDecides("fail") \/ ChallengeUndecided
  \/ Settle \/ Done

Spec == Init /\ [][Next]_vars

NoPayWhileUnresolved == paid => ~Unresolved
NoSettleWhileUnresolved == settled => ~Unresolved
FailedNeverPaid == phase \in {"finalFail", "missed", "undecided", "dropped"} => ~paid
SilenceNotCheaper == (phase = "missed" /\ settled) => slash >= FailSlash
UndecidableNotPunished == phase = "undecided" => slash = 0
ProvisionalNeedsWindowOrChallenge == phase \in {"finalPass", "finalFail"} => resolvedVia \in {"prune", "challenge"}
SettledAtMostOnce == settles <= (IF anomalyUsed THEN 2 ELSE 1)
NothingLockedAtTheEnd == Final => coll # "locked"
LockedWhileUnresolved == Unresolved => coll = "locked"
ForfeitOnlyForOwnFault == coll = "forfeited" <=> phase \in {"finalFail", "missed"}
====
