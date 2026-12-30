/-!
# Runtime constants (FLChain spec 55 / FL protocol 14)

Transcribed from `chain/runtime/src/lib.rs` and `chain/pallets/rewards/src/slashing.rs`.
Checked by `fl/tests/test_spec54_math.py`.
All money amounts are natural numbers (the runtime uses `u128` balances);
all rates are basis points out of `bpsDenom = 10_000`.
-/

namespace FlchainFormal.Params

/-- Basis-point denominator used throughout the pallets. -/
def bpsDenom : Nat := 10000

/-- `AuditProbabilityBps = ConstU16<2_500>` (runtime lib.rs:657). -/
def auditProbabilityBps : Nat := 2500

/-- `AuditFailureSlashBps = ConstU16<1_000>` (runtime lib.rs:658);
also `SlashReason::AuditFailure.base_bps()` (slashing.rs:32). -/
def auditFailureSlashBps : Nat := 1000

/-- `SlashReason::AuditFailure.escalation_bps()` (slashing.rs:45). -/
def auditFailureEscalationBps : Nat := 250

/-- Cap inside `apply_slash`: `.min(8_000)` (slashing.rs:92). -/
def slashCapBps : Nat := 8000

/-- `MinWorkerBond = ConstU128<15_000>` (runtime lib.rs:652). -/
def minWorkerBond : Nat := 15000

/-- `BaseRewardPerCommitment = ConstU128<100>` (runtime lib.rs:1106),
also `MaxRewardPerCommitment` (runtime lib.rs:659). -/
def baseRewardPerCommitment : Nat := 100

/-- `AUDITED_STEPS_PER_ROUND: u32 = 5` (runtime lib.rs:284): three uniform
anchors plus up to two contiguity openings (ADR 0084). -/
def auditedStepsPerRound : Nat := 5

/-- Number of uniform anchors among the audited steps (`count - 2`,
fl-pow lib.rs:245). -/
def uniformAnchors : Nat := 3

/-- `MinWorkersPerShard = ConstU32<3>` (runtime lib.rs:629). -/
def minWorkersPerShard : Nat := 3

/-- `MinRobustCohort = ConstU32<5>` (runtime lib.rs:860). -/
def minRobustCohort : Nat := 5

/-- `MinAuditCommitteeSize = ConstU32<7>` (runtime lib.rs:964). -/
def minAuditCommitteeSize : Nat := 7

/-- `ChallengeWindowBlocks = ConstU32<600>` (runtime lib.rs:982). -/
def challengeWindowBlocks : Nat := 600

/-- `AnomalyAuditTimeoutBlocks = ConstU32<2000>` (runtime lib.rs:803);
exceeds the 1805-block worst-case retryable challenge horizon. -/
def anomalyAuditTimeoutBlocks : Nat := 2000

end FlchainFormal.Params
