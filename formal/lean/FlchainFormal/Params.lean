/-!
# Runtime constants (FLChain spec 52 / FL protocol 13)

Transcribed from `chain/runtime/src/lib.rs` and `chain/pallets/rewards/src/slashing.rs`
at commit `22d75cffca3e59922edfa3c8cf82b55a0dc6c469`. Read-only for slice files.
All money amounts are natural numbers (the runtime uses `u128` balances);
all rates are basis points out of `bpsDenom = 10_000`.
-/

namespace FlchainFormal.Params

/-- Basis-point denominator used throughout the pallets. -/
def bpsDenom : Nat := 10000

/-- `AuditProbabilityBps = ConstU16<2_500>` (runtime lib.rs:601). -/
def auditProbabilityBps : Nat := 2500

/-- `AuditFailureSlashBps = ConstU16<1_000>` (runtime lib.rs:602);
also `SlashReason::AuditFailure.base_bps()` (slashing.rs:32). -/
def auditFailureSlashBps : Nat := 1000

/-- `SlashReason::AuditFailure.escalation_bps()` (slashing.rs:45). -/
def auditFailureEscalationBps : Nat := 250

/-- Cap inside `apply_slash`: `.min(8_000)` (slashing.rs:91). -/
def slashCapBps : Nat := 8000

/-- `MinWorkerBond = ConstU128<15_000>` (runtime lib.rs:596). -/
def minWorkerBond : Nat := 15000

/-- `BaseRewardPerCommitment = ConstU128<100>` (runtime lib.rs:1040),
also `MaxRewardPerCommitment` (runtime lib.rs:603). -/
def baseRewardPerCommitment : Nat := 100

/-- `AUDITED_STEPS_PER_ROUND: u32 = 5` (runtime lib.rs:260): three uniform
anchors plus up to two contiguity openings (ADR 0084). -/
def auditedStepsPerRound : Nat := 5

/-- Number of uniform anchors among the audited steps (`count - 2`,
fl-pow lib.rs:239). -/
def uniformAnchors : Nat := 3

/-- `MinWorkersPerShard = ConstU32<3>` (runtime lib.rs:573). -/
def minWorkersPerShard : Nat := 3

/-- `MinRobustCohort = ConstU32<5>` (runtime lib.rs:796). -/
def minRobustCohort : Nat := 5

/-- `MinAuditCommitteeSize = ConstU32<7>` (runtime lib.rs:900). -/
def minAuditCommitteeSize : Nat := 7

/-- `ChallengeWindowBlocks = ConstU32<600>` (runtime lib.rs:917). -/
def challengeWindowBlocks : Nat := 600

end FlchainFormal.Params
