#![cfg_attr(not(feature = "std"), no_std)]
#![allow(clippy::large_enum_variant)]
// FRAME generics make some storage/closure return types inherently verbose;
// factoring them into aliases hurts readability more than it helps here.
#![allow(clippy::type_complexity)]
// Extrinsics are flat argument lists by design (SCALE-encoded call data);
// bundling them into structs would change the call encoding for no gain.
#![allow(clippy::too_many_arguments)]

mod difficulty;
mod dp_budget;
pub mod migrations;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
#[cfg(test)]
mod tests;

mod types;
mod verification;
mod vrf;
pub mod weights;

pub use weights::WeightInfo;

use codec::Encode;
// The pallet module has its own `use sp_std::vec::Vec`, but the free
// functions below sit OUTSIDE it and compile under `no_std` in the wasm
// runtime, where `Vec` is not in the prelude.
use sp_std::vec::Vec;

pub use difficulty::adjust_difficulty;
pub use dp_budget::{DP_SIGMA_QUANT_SCALE, LN_INV_DELTA_MILLI, round_epsilon_milli};
pub use pallet::*;
pub use types::{
    AuditExecutionPolicyData, AuditRequest, AuditRequestData, AuditResult, AuditResultData,
    AuditSelection, AuditSelectionData, DP_ACCOUNTANT_ID_RDP, DpPolicyData, GradientCommitment,
    GradientCommitmentData, MAX_WORKER_STD_QUANTIZED, NO_BASELINE_STD_SENTINEL, SignedLeafData,
    TrainingTranscriptMetaData, V21_QUANTIZATION_VERSION, VectorCommitmentMetaData,
    VerificationContext, VerificationOutcome, VrfOutput, VrfOutputData, WorkerRecord,
};
pub use verification::{VerificationError, verify_commitment, verify_commitment_fields};
pub use vrf::{
    construct_vrf_input, derive_vrf_output, encode_vrf_proof, evaluate, verify_vrf_proof,
};

/// Machine-readable protocol contract: since spec 44 (ADR 0055) a commitment
/// carries no VSS integer commitment, range/mod proof or norm scalar.
pub const VSS_IN_COMMITMENT: bool = false;

/// Spec 57 (ADR 0094): benchmark support for signed batch leaves.
#[cfg(feature = "runtime-benchmarks")]
pub trait BatchBenchmarkHelper<AccountId, Signature> {
    /// A worker account that [`Self::sign`] can sign for.
    fn worker(index: u32) -> AccountId;
    /// `who`'s signature over `message`.
    fn sign(who: &AccountId, message: &[u8]) -> Signature;
}

/// Atomic cleanup of pre-commit aggregation authority before an empty epoch skip.
pub trait EmptyEpochCleanup {
    fn cleanup(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
    ) -> frame_support::dispatch::DispatchResult;
    fn weight() -> frame_support::weights::Weight;
}

impl EmptyEpochCleanup for () {
    fn cleanup(
        _: flchain_task_registry::TaskId,
        _: u32,
    ) -> frame_support::dispatch::DispatchResult {
        Ok(())
    }
    fn weight() -> frame_support::weights::Weight {
        frame_support::weights::Weight::zero()
    }
}

/// Callback for downstream pallets (rewards) whenever FL-PoW produces an
/// on-chain verified fact. This replaces the old flow where an off-chain
/// operator mirrored these facts into the rewards pallet via Root extrinsics:
/// contributions are now derived exclusively from verified chain state.
pub trait FlPowObserver<AccountId> {
    /// A commitment for (task, epoch, worker, shard) passed full on-chain
    /// verification. Guaranteed unique per (worker, task, epoch, shard).
    fn on_verified_commitment(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
        shard_index: u16,
        num_samples: u32,
        num_steps: u32,
        requires_sketch: bool,
    );

    /// An audit for (task, epoch, worker, shard) reached a committee verdict.
    fn on_audit_resolved(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
        passed: bool,
    );

    /// Apply sanctions for an attributable missing reveal (not a fraud verdict).
    /// Return true when the observer applied the shared offence schedule;
    /// otherwise fl-pow applies its configured bond-only fallback.
    fn on_audit_reveal_missed(_epoch: u32, _worker: &AccountId) -> bool {
        false
    }

    /// An audit closed without enough revealed votes to establish either
    /// PASS or FAIL. Downstream settlement must treat the contribution as
    /// non-payable, but must not apply worker-fault slashing.
    fn on_audit_inconclusive(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
    );
}

impl<AccountId> FlPowObserver<AccountId> for () {
    fn on_verified_commitment(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
        _shard_index: u16,
        _num_samples: u32,
        _num_steps: u32,
        _requires_sketch: bool,
    ) {
    }

    fn on_audit_resolved(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
        _passed: bool,
    ) {
    }

    fn on_audit_inconclusive(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
    ) {
    }
}

/// Source of the audit committee that resolves probabilistic audits by
/// threshold vote. The runtime wires this to the active DPoS delegate set
/// (validators double as the verification committee during early testnets).
pub trait AuditCommitteeProvider<AccountId> {
    fn is_member(who: &AccountId) -> bool;
    fn member_count() -> u32;
    /// Snapshot the current fallback committee.
    ///
    /// The challenge path must retain and exclude the *entire* base
    /// committee, including members that never revealed. A membership-only
    /// provider cannot provide that accountability boundary.
    fn members() -> Vec<AccountId>;
}

pub type GradientCommitmentOf<T> = GradientCommitmentData<<T as frame_system::Config>::AccountId>;
pub type AuditRequestOf<T> = AuditRequestData<<T as frame_system::Config>::AccountId>;
pub type AuditSelectionOf<T> = AuditSelectionData<<T as frame_system::Config>::AccountId>;
pub type AuditResultOf<T> = AuditResultData<<T as frame_system::Config>::AccountId>;

pub(crate) fn audit_submission_context_hash(
    parent_hash_bytes: &[u8],
    submission_block: u64,
) -> [u8; 32] {
    (
        b"FLCHAIN-AUDIT-SUBMISSION-CONTEXT-V1".as_slice(),
        parent_hash_bytes,
        submission_block,
    )
        .encode()
        .using_encoded(sp_io::hashing::blake2_256)
}

/// Spec 57 (ADR 0094): the 32-byte digest a worker signs for one batched
/// commitment. One SCALE tuple binds protocol, genesis and commitment,
/// covering every field of the commitment.
///
/// The digest also stands in for the VRF pre-output when the leaf's delayed
/// audit selection is drawn. That keeps the draw unpredictable for the same
/// reason as on the single path: the entropy it is mixed with is pinned
/// `AuditEntropyDelayBlocks` after the batch is included, so choosing the
/// commitment's bytes cannot steer the outcome.
pub fn batch_leaf_message<AccountId: Encode>(
    protocol_version: u32,
    genesis_hash: &[u8],
    commitment: &GradientCommitmentData<AccountId>,
) -> [u8; 32] {
    (
        b"FLCHAIN-BATCH-LEAF-V1".as_slice(),
        protocol_version,
        genesis_hash,
        commitment,
    )
        .using_encoded(sp_io::hashing::blake2_256)
}

pub(crate) fn derive_delayed_audit_output<AccountId: Encode>(
    selection: &AuditSelectionData<AccountId>,
    entropy: &[u8; 32],
) -> VrfOutput {
    (
        b"FLCHAIN-DELAYED-AUDIT-V1".as_slice(),
        &selection.worker,
        selection.task_id,
        selection.epoch,
        selection.shard_index,
        selection.vrf_pre_output,
        selection.submitted_at,
        entropy,
    )
        .encode()
        .using_encoded(sp_io::hashing::blake2_256)
}

/// Domain separator for PoTT audit step selection. Must match
/// `fl/flchain_fl/pott.py::_AUDIT_STEP_DOMAIN`.
const AUDIT_STEP_DOMAIN: &[u8] = b"flchain-pott-audit-step-v1";

/// SHA-256 over LENGTH-PREFIXED parts — the twin of `pott.py::_h`.
///
/// Deliberately not `blake2_256` and not plain concatenation: this must
/// reproduce the Python byte-for-byte, and the 4-byte big-endian length
/// prefix is what stops `("ab","c")` and `("a","bc")` colliding.
fn pott_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut buffer = Vec::new();
    for part in parts {
        buffer.extend_from_slice(&(part.len() as u32).to_be_bytes());
        buffer.extend_from_slice(part);
    }
    sp_io::hashing::sha2_256(&buffer)
}

/// The `m` transcript step indices an audit probes (P2b of
/// docs/FLPOW_SECURITY.md S1). Twin of `pott.py::derive_audit_steps`.
///
/// `beacon` MUST be the DELAYED audit beacon. If indices were derivable from
/// anything available at submission time, a worker could fabricate every step
/// except the known probes and defeat the spot check.
///
/// Returns distinct indices, ascending.
pub fn audit_step_indices(beacon: &[u8; 32], num_leaves: u32, count: u32) -> Vec<u32> {
    if num_leaves == 0 || count == 0 {
        return Vec::new();
    }
    let wanted = count.min(num_leaves) as usize;
    let mut picked: Vec<u32> = Vec::with_capacity(wanted);
    let mut counter: u32 = 0;
    while picked.len() < wanted {
        let digest = pott_hash(&[AUDIT_STEP_DOMAIN, beacon, &counter.to_be_bytes()]);
        for chunk in digest.chunks_exact(4) {
            if picked.len() >= wanted {
                break;
            }
            let value = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let index = value % num_leaves;
            if !picked.contains(&index) {
                picked.push(index);
            }
        }
        counter = counter.saturating_add(1);
        if counter > num_leaves.saturating_mul(4).saturating_add(64) {
            break; // pathological guard, mirrors the Python
        }
    }
    // Protocol 13: preserve the first count-2 uniform anchors, then include
    // a three-step contiguous replay window at the first anchor. Fill any
    // overlaps from the original draws so the disclosure budget stays exact.
    if wanted >= 5 {
        let mut selected = picked[..wanted - 2].to_vec();
        let start = picked[0].min(num_leaves - 3);
        for index in start..start + 3 {
            if !selected.contains(&index) {
                selected.push(index);
            }
        }
        for index in picked {
            if selected.len() == wanted {
                break;
            }
            if !selected.contains(&index) {
                selected.push(index);
            }
        }
        picked = selected;
    }
    picked.sort_unstable();
    picked
}

/// S3.3: the key the CHALLENGE round of an audit votes under.
///
/// A separate digest over the same `audit_key`, so the challenge reuses the
/// existing committee / commit / reveal / deadline maps without a single new
/// storage item — and without any chance of a challenge vote being counted
/// as an original one, which sharing a key would allow.
pub fn challenge_key(audit: &[u8; 32]) -> [u8; 32] {
    (b"FLCHAIN-AUDIT-CHALLENGE-V1".as_slice(), audit)
        .encode()
        .using_encoded(sp_io::hashing::blake2_256)
}

/// Digest identifying one audit — the storage key for its committee, vote
/// commitments and reveals (P1 of docs/FLPOW_SECURITY.md).
pub fn audit_key<AccountId: Encode>(
    task_id: flchain_task_registry::TaskId,
    worker: &AccountId,
    epoch: u32,
    shard_index: u16,
) -> [u8; 32] {
    (
        b"FLCHAIN-AUDIT-KEY-V1".as_slice(),
        task_id,
        worker,
        epoch,
        shard_index,
    )
        .encode()
        .using_encoded(sp_io::hashing::blake2_256)
}

/// The value a committee member commits to before revealing its verdict.
///
/// `evidence_hash` is in the preimage from day one even though nothing
/// produces one yet: P2b's re-execution evidence must be commit-revealed
/// too, or a lazy voter copies the first published digest — which is exactly
/// the copying that commit-reveal exists to stop.
pub fn audit_vote_commitment<AccountId: Encode>(
    voter: &AccountId,
    audit_key: &[u8; 32],
    policy_id: u32,
    passed: bool,
    audit_score_bps: u16,
    evidence_hash: &Option<[u8; 32]>,
    nonce: &[u8; 32],
) -> [u8; 32] {
    (
        b"FLCHAIN-AUDIT-VOTE-COMMIT-V2".as_slice(),
        voter,
        audit_key,
        policy_id,
        passed,
        audit_score_bps,
        evidence_hash,
        nonce,
    )
        .encode()
        .using_encoded(sp_io::hashing::blake2_256)
}

#[frame_support::pallet]
pub mod pallet {
    use flchain_task_registry::TaskStatus;
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_runtime::{
        Perbill,
        traits::{IdentifyAccount, One, SaturatedConversion, Saturating, Verify, Zero},
    };
    use sp_std::vec::Vec;

    use super::{
        AuditCommitteeProvider, AuditExecutionPolicyData, AuditRequestOf, AuditResultOf,
        AuditSelectionOf, EmptyEpochCleanup, FlPowObserver, GradientCommitmentOf,
        MAX_WORKER_STD_QUANTIZED, NO_BASELINE_STD_SENTINEL, VerificationContext, VerificationError,
        WorkerRecord, audit_submission_context_hash, derive_delayed_audit_output, evaluate,
        verify_commitment, verify_commitment_fields,
    };
    use crate::weights::WeightInfo;

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        type EmptyEpochCleanup: EmptyEpochCleanup;
        #[pallet::constant]
        type MaxVerifiedCommitmentsPerTask: Get<u32>;

        /// All epochs kept concurrently, in addition to the latest page.
        #[pallet::constant]
        type MaxArchivedCommitmentEpochs: Get<u32>;

        /// Pending requests and settled results must fit every retained page.
        #[pallet::constant]
        type MaxTaskAuditEntries: Get<u32>;

        #[pallet::constant]
        type MinTrainSteps: Get<u32>;

        #[pallet::constant]
        type MaxTrainSteps: Get<u32>;

        #[pallet::constant]
        type BlockTimeMs: Get<u64>;

        #[pallet::constant]
        type TargetRoundTimeMs: Get<u64>;

        #[pallet::constant]
        type AuditProbability: Get<Perbill>;

        /// Legacy norm-deviation parameter, inert since runtime spec 39.
        #[pallet::constant]
        type MaxNormDeviationMultiplier: Get<u128>;

        /// Minimum acceptable quantized DP sigma (noise multiplier).
        ///
        /// Commitments declaring a smaller sigma are rejected. This constrains
        /// and bills the declared policy; it does not prove that the worker
        /// actually added noise. The scale is the fixed-point factor the FL
        /// worker uses to quantize sigma; a value of `0` disables the floor.
        #[pallet::constant]
        type MinDpSigmaQuantized: Get<u64>;

        /// Maximum acceptable quantized DP sigma (noise multiplier), in the
        /// same fixed-point scale as [`Self::MinDpSigmaQuantized`].
        ///
        /// Without an upper bound, the self-reported sigma doubles as the DP
        /// billing input: a worker could declare an absurd sigma (e.g. 80.0,
        /// i.e. 80_000_000 quantized) to drive the conservative per-round
        /// epsilon estimate (`dp_budget::round_epsilon_milli`, which scales as
        /// `1/sigma^2`) to ~0 while actually training at a low sigma. This cap
        /// keeps declared-policy accounting within its supported range. It
        /// does not prove that the declared noise was applied.
        #[pallet::constant]
        type MaxDpSigmaQuantized: Get<u64>;

        /// Upper bound on the self-reported `num_samples` per round.
        ///
        /// `num_samples` is passed straight to the rewards observer as the
        /// contribution weight, so without a bound a worker could inflate its
        /// contribution arbitrarily; zero (no data) must also be rejected.
        #[pallet::constant]
        type MaxSamplesPerRound: Get<u32>;

        /// spec 48 (ADR 0059): per-step sample ceiling applied when the
        /// commitment carries the PoTT binding.
        ///
        /// The remaining inflation channel after `MaxSamplesPerRound` and the
        /// `n_records` cap was a worker declaring `num_samples = n_records`
        /// while training tiny batches — the audit replays selected steps but
        /// never recounts samples. Once `transcript_meta` is present,
        /// `num_leaves` provably equals `num_steps`, so the declared count
        /// may not exceed `num_leaves * MaxBatchSizePerStep`. The runtime
        /// fixes this at the audit disclosure budget
        /// (`MAX_AUDIT_RECORDS_PER_ROUND` = 256): any round whose per-step
        /// batch exceeded it could never construct a reveal, so no
        /// defensible commitment can claim more samples per step. The bound
        /// deliberately covers the full budget rather than `budget /
        /// AuditedStepsPerRound`, because the audit only re-executes `m`
        /// steps — unaudited steps may legitimately train on the whole
        /// budget as one batch.
        #[pallet::constant]
        type MaxBatchSizePerStep: Get<u32>;

        /// Upper bound on the committed vector length (`vector_meta.vector_len`).
        ///
        /// The aggregation pallet opens `min(sketch_dim, vector_len)`
        /// coordinates against the committed update, so an absurd vector_len
        /// must not be accepted untouched. The lower bound (`vector_len >=
        /// sketch_dim`) is enforced structurally against the task's sketch
        /// config at verification time.
        #[pallet::constant]
        type MaxVectorLen: Get<u32>;

        /// Weight information for this pallet's extrinsics and hooks.
        type WeightInfo: crate::weights::WeightInfo;

        /// How many blocks after submission the audit selection is resolved.
        ///
        /// The resolution entropy folds several block hashes from around the
        /// resolution height, so a single block author cannot unilaterally grind
        /// the ≤`AuditProbability` outcome by choosing one block's contents.
        /// A larger delay spreads the entropy across more independent authors.
        /// Must be ≥ 1 (0 is treated as 1). Must stay well under the runtime's
        /// `BlockHashCount` so the historical hashes are still available.
        #[pallet::constant]
        type AuditEntropyDelayBlocks: Get<u32>;

        /// Spec 55: weight the `on_initialize` hook may spend each block
        /// resolving queued audit selections (oldest first). Work that does
        /// not fit stays queued for the next block, and `on_idle` drains more
        /// with whatever weight the block leaves unused. The integrity test
        /// requires it to cover at least one worst-case (selected) entry, so
        /// the queue always makes progress.
        #[pallet::constant]
        type AuditResolutionBudget: Get<Weight>;

        /// Spec 55: back-pressure instead of a fixed per-block cap. A new
        /// audit selection is refused (`AuditQueueCongested`) while the oldest
        /// unresolved selection is more than this many blocks overdue, which
        /// bounds how late any audit can be drawn relative to its submission.
        #[pallet::constant]
        type MaxAuditSelectionLagBlocks: Get<u32>;

        /// Downstream observer of verified commitments and audit verdicts
        /// (wired to the rewards pallet in the runtime). Contributions are
        /// derived from these on-chain facts; no Root injection path exists.
        type CommitmentObserver: FlPowObserver<Self::AccountId>;

        /// The committee whose threshold vote resolves probabilistic audits
        /// (wired to the active DPoS delegate set in the runtime).
        type AuditCommittee: AuditCommitteeProvider<Self::AccountId>;

        /// Maximum recorded votes per pending audit.
        #[pallet::constant]
        type MaxAuditVotes: Get<u32>;

        /// P1: size of a sampled per-audit verification committee.
        #[pallet::constant]
        type MaxAuditCommittee: Get<u32>;

        /// S3.3: upper bound for a challenge committee. The challenge
        /// committee must be strictly larger than the original committee, so
        /// this value must exceed `MaxAuditCommittee`.
        #[pallet::constant]
        type MaxChallengeCommittee: Get<u32>;

        /// P1: the verifier pool must hold at least this many bonded
        /// verifiers before a committee can be sampled from it. Below this
        /// the DELEGATE FALLBACK applies — but only until the pool has ever
        /// reached the threshold (see `DelegateFallbackClosed`).
        #[pallet::constant]
        type MinAuditCommitteeSize: Get<u32>;

        /// P1: blocks a drawn committee has to commit + reveal its votes.
        /// Must comfortably exceed the worker's reveal-publication latency:
        /// a verifier that commits before the worker has published its
        /// audit reveal seals a FAIL that the reveal would have refuted.
        #[pallet::constant]
        type AuditVoteDeadlineBlocks: Get<u32>;

        /// P1: blocks at the start of `AuditVoteDeadlineBlocks` reserved
        /// exclusively for commitments. Reveals are rejected until this
        /// sub-window ends. Values are clamped to `[1, total_window - 1]`,
        /// with a minimum total window of two blocks.
        #[pallet::constant]
        type AuditCommitPhaseBlocks: Get<u32>;

        /// P2b: how many transcript steps (`m`) one audit re-executes.
        ///
        /// This is the whole cost/soundness dial. A worker that skipped a
        /// fraction `j/k` of its steps evades all `m` probes with probability
        /// `((k−j)/k)^m`, while the audit costs `m/k` of the round — with
        /// `k = 500, m = 3` that is 0.6%, which is what makes a high audit
        /// rate affordable at all.
        #[pallet::constant]
        type AuditedStepsPerRound: Get<u32>;

        /// Legacy S4 cohort telemetry parameter, inert since spec 39.
        #[pallet::constant]
        type MaxCohortZX100: Get<u32>;

        /// Legacy S4 cohort telemetry parameter, inert since spec 39.
        #[pallet::constant]
        type CohortMadFloorBps: Get<u16>;

        /// Legacy S4 cohort telemetry parameter, inert since spec 39.
        #[pallet::constant]
        type MinCohortSize: Get<u32>;

        /// S3.3: blocks after a verdict settles during which it may be
        /// disputed. Must exceed the time an independent party needs to
        /// re-execute the revealed material, or the fraud proof is
        /// theoretical.
        #[pallet::constant]
        type ChallengeWindowBlocks: Get<u32>;

        /// S3.3: how many times larger the challenge committee is than the
        /// original. The second opinion has to be harder to capture than the
        /// first, or a majority that captured one captures both.
        #[pallet::constant]
        type ChallengeCommitteeMultiplier: Get<u32>;

        /// S3.3: maximum number of successfully opened second-opinion
        /// committees for one provisional verdict.
        ///
        /// An inconclusive committee is infrastructure uncertainty, so it
        /// cannot justify slashing the challenger. It also cannot extend the
        /// dispute forever: after this bounded number of attempts the stored
        /// base verdict is finalized. Zero is treated as one.
        #[pallet::constant]
        type MaxChallengeAttempts: Get<u32>;

        /// S3.3: bond fraction slashed from a challenger whose challenge
        /// failed. A costless wrong challenge is a griefing vector against
        /// every honest committee.
        #[pallet::constant]
        type FailedChallengeSlashBps: Get<u32>;

        /// S3.3: bond fraction slashed from each original voter whose
        /// verdict was overturned. Dissenting voters are untouched — that
        /// asymmetry is what makes an honest minority safe to be.
        #[pallet::constant]
        type WrongVerdictSlashBps: Get<u32>;

        /// P1: bps of a verifier's bond slashed for committing a vote and
        /// never revealing it (a committed-but-unrevealed vote is
        /// indistinguishable from withholding).
        #[pallet::constant]
        type MissedRevealSlashBps: Get<u32>;

        /// spec 47: bps of the audited WORKER's `WORKER_RESERVE_ID` bond
        /// slashed when `close_audit_vote` ends an audit inconclusive
        /// because no `AuditRevealDigests` entry exists — the worker never
        /// sent its own `commit_audit_reveal` inside the committee's commit
        /// window, which that close call has already proved shut.
        ///
        /// Bond-only fallback for observers without a shared offence ledger.
        /// Production rewards handles the miss with its AuditFailure-equivalent
        /// schedule and shared SlashCount, while keeping an INCONCLUSIVE verdict.
        #[pallet::constant]
        type MissedAuditRevealSlashBps: Get<u32>;

        /// Epochs that must elapse past a task's current epoch before
        /// permissionless pruning may reclaim that epoch's bounded storage.
        #[pallet::constant]
        type PruneRetentionEpochs: Get<u32>;

        /// Default on-chain declared-policy budget ceiling per `(worker, task)`
        /// pair, in milli-epsilon units (e.g. `8_000` = epsilon 8.0 at
        /// delta 1e-5 for a matching executed mechanism).
        ///
        /// Each verified commitment charges a conservative per-round policy
        /// projection (`dp_budget::round_epsilon_milli`, no-subsampling zCDP
        /// bound — see docs/PRIVACY.md); once the accumulated charge would
        /// exceed the ceiling, further submissions are rejected with
        /// `DpBudgetExhausted`. `0` disables enforcement. Genesis-overridable
        /// via [`DpBudgetLimit`] (dev chains disable it; the Python
        /// `RDPAccountant` maintains a local RDP projection). Neither counter
        /// proves that the declared mechanism executed.
        #[pallet::constant]
        type MaxDpBudgetMilli: Get<u64>;

        /// spec 46: how long a task's CURRENT epoch must live before the
        /// permissionless `skip_empty_task_epoch` may advance it while it
        /// carries ZERO verified commitments.
        ///
        /// Measured from task-registry's `TaskEpochStartedAt` stamp
        /// (assignment, then each epoch advance). The window exists so a
        /// crank cannot churn through epochs faster than honest workers can
        /// land their first commitment: skipping is only safe once an epoch
        /// had a fair submission window and produced NOTHING. On a
        /// `RequireTranscript` chain the first epoch can never produce one
        /// (dataset coverage starts at `task.epoch + 1`), so the window is
        /// also the price of each rescue skip; it must comfortably exceed
        /// the workers' off-chain reaction loop (~one round interval).
        #[pallet::constant]
        type EmptyEpochGraceBlocks: Get<u32>;

        /// Global FL protocol version used by batch signatures.
        type BatchProtocolVersion: Get<u32>;

        /// Restrict signatures to the benchmarked verification path.
        type LeafSignatureFilter: frame_support::traits::Contains<Self::LeafSignature>;

        /// Spec 57 (ADR 0094): most commitments one `submit_commitment_batch`
        /// may carry. Must not exceed `MaxVerifiedCommitmentsPerTask`.
        #[pallet::constant]
        type MaxBatchLeaves: Get<u32>;

        /// Spec 57 (ADR 0094): the signature a worker puts on its own batched
        /// commitment, verified against the worker's account
        /// (`MultiSignature` in the runtime).
        type LeafSignature: Verify<Signer: IdentifyAccount<AccountId = Self::AccountId>> + Parameter;

        /// Produces signed batch leaves for the benchmarks.
        #[cfg(feature = "runtime-benchmarks")]
        type BenchmarkHelper: crate::BatchBenchmarkHelper<Self::AccountId, Self::LeafSignature>;
    }

    pub type SignedLeafOf<T> =
        super::SignedLeafData<<T as frame_system::Config>::AccountId, <T as Config>::LeafSignature>;

    /// Spec 55 moved delayed audit selections from one bounded vector per
    /// block to an append-only queue (see [`AuditSelectionQueue`]).
    pub const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn worker_records)]
    pub type WorkerRecords<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, WorkerRecord, OptionQuery>;

    /// On-chain record of the block at which a worker first registered its
    /// (immutable) VRF key. Written once at registration and exposed for
    /// observability / audit tooling.
    ///
    /// NOTE: the anti-grind guarantee is provided by (a) the key being
    /// immutable once registered and (b) the audit path re-deriving and
    /// validating the DP beacon against that key (`dp_audit`) — NOT by any
    /// read of this map. It is a record, not the enforcement mechanism.
    #[pallet::storage]
    #[pallet::getter(fn vrf_key_registered_at)]
    pub type VrfKeyRegisteredAt<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u64, OptionQuery>;

    /// On-chain record of the worker's DP beacon block, computed at
    /// registration as `registered_at + AuditEntropyDelayBlocks`.
    ///
    /// Recorded for auditability. It is NOT currently read by the
    /// verification/audit path, which recomputes the beacon at audit time;
    /// wiring this stored value into that path (so a later
    /// `AuditEntropyDelayBlocks` change cannot retroactively move an
    /// already-registered key's beacon) is a tracked follow-up.
    #[pallet::storage]
    #[pallet::getter(fn vrf_key_beacon_block)]
    pub type VrfKeyBeaconBlock<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u64, OptionQuery>;

    /// Most recent submitted epoch. The storage key and SCALE encoding
    /// are preserved. Spec 58 requires draining live pre-upgrade tasks.
    #[pallet::storage]
    #[pallet::getter(fn verified_commitments)]
    pub type VerifiedCommitments<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<GradientCommitmentOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    /// Prior epoch pages, bounded and enumerated by ArchivedCommitmentEpochs.
    #[pallet::storage]
    pub type ArchivedCommitmentPages<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        Blake2_128Concat,
        u32,
        BoundedVec<GradientCommitmentOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        OptionQuery,
    >;

    /// Prune one eligible page per call. Rotate partially pinned pages
    /// behind the others so an open dispute cannot starve cleanup.
    #[pallet::storage]
    pub type ArchivedCommitmentEpochs<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<u32, T::MaxArchivedCommitmentEpochs>,
        ValueQuery,
    >;

    /// Lightweight presence index for verified V2 commitment shards, keyed
    /// by `(task, training epoch)`.
    ///
    /// Aggregation completion/reward guards need only shard presence. Reading
    /// [`VerifiedCommitments`] for every recipient would repeatedly decode
    /// the bounded vector's proof blobs, so successful V2 submissions and
    /// pruning rebuild this de-duplicated index. Absence of an index key is
    /// treated as legacy/unmigrated state by [`Pallet::v2_commitment_shards`],
    /// which falls back to the authoritative commitments instead of failing
    /// open. An explicitly stored empty vector after pruning is authoritative.
    #[pallet::storage]
    #[pallet::getter(fn verified_v2_commitment_shards)]
    pub type VerifiedV2CommitmentShards<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        Blake2_128Concat,
        u32,
        BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    #[pallet::storage]
    #[pallet::getter(fn pending_audits)]
    pub type PendingAudits<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<AuditRequestOf<T>, T::MaxTaskAuditEntries>,
        ValueQuery,
    >;

    /// Legacy (spec <= 54) per-block selection buckets, capped at
    /// `MaxVerifiedCommitmentsPerTask` entries per block for the whole
    /// network. Never written since spec 55; the storage-version-1 migration
    /// moves any remaining entries into [`AuditSelectionQueue`].
    #[pallet::storage]
    pub type PendingAuditSelections<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u64,
        BoundedVec<AuditSelectionOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    /// Spec 55: delayed audit selections keyed by `(resolve height, index)`.
    ///
    /// Appending is O(1) (one length read, one entry write, one length
    /// write), so there is no per-block ceiling on submissions: the block
    /// weight limit is the only limit. Entries are resolved strictly in
    /// `(height, index)` order by a weight-metered drain, using the entropy
    /// pinned for their height ([`AuditSelectionEntropy`]), so WHEN an entry
    /// is processed never changes WHETHER it is selected.
    #[pallet::storage]
    pub type AuditSelectionQueue<T: Config> =
        StorageDoubleMap<_, Twox64Concat, u64, Twox64Concat, u32, AuditSelectionOf<T>, OptionQuery>;

    /// Spec 55: number of entries ever appended at a resolve height.
    #[pallet::storage]
    pub type AuditSelectionQueueLen<T: Config> = StorageMap<_, Twox64Concat, u64, u32, ValueQuery>;

    /// Spec 55: audit entropy pinned in `on_initialize` of the resolve
    /// height itself (the same hashes the spec-54 hook folded), kept until
    /// every entry of that height is resolved. A block author who defers
    /// resolution by filling blocks therefore cannot re-roll the draw.
    #[pallet::storage]
    pub type AuditSelectionEntropy<T: Config> =
        StorageMap<_, Twox64Concat, u64, [u8; 32], OptionQuery>;

    /// Spec 55: next `(height, index)` to resolve. Every entry before it is
    /// resolved; `None` means the queue has never been used.
    #[pallet::storage]
    pub type AuditSelectionCursor<T: Config> = StorageValue<_, (u64, u32), OptionQuery>;

    /// Number of delayed audit selections that have not reached their
    /// entropy-resolution block, keyed by task.
    ///
    /// [`PendingAuditSelections`] is keyed by future block number, so a task
    /// completion guard cannot find its entries without scanning an
    /// unbounded set of block buckets. This O(1) companion is incremented
    /// only after an entry is successfully queued and decremented exactly
    /// once when that entry is consumed by the resolution hook.
    #[pallet::storage]
    #[pallet::getter(fn pending_selections_by_task)]
    pub type PendingSelectionsByTask<T: Config> =
        StorageMap<_, Blake2_128Concat, flchain_task_registry::TaskId, u32, ValueQuery>;

    /// Number of delayed audit selections that have not reached their entropy
    /// resolution block, keyed by `(training epoch, worker)`.
    ///
    /// Rewards must not settle a contribution while its probabilistic audit
    /// decision is still unknown: otherwise a worker can advance a V1 task and
    /// collect before the delayed selection hook runs. This index makes that
    /// pre-draw state O(1) to query without scanning the per-block queue.
    #[pallet::storage]
    #[pallet::getter(fn pending_selections_by_epoch_worker)]
    pub type PendingSelectionsByEpochWorker<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, u32, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Number of scheduled audits whose worker-facing result is not final,
    /// keyed by `(training epoch, worker)`.
    ///
    /// A determinate base vote remains counted throughout its fraud-challenge
    /// window. The count is released only when `finalize_audit` records the
    /// terminal PASS/FAIL, or when a base vote closes terminally
    /// `INCONCLUSIVE`. Rewards uses this index as a settlement escrow gate.
    #[pallet::storage]
    #[pallet::getter(fn unresolved_audits_by_epoch_worker)]
    pub type UnresolvedAuditsByEpochWorker<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, u32, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Per-worker total of [`PendingSelectionsByEpochWorker`] plus
    /// [`UnresolvedAuditsByEpochWorker`] across all epochs. Task-registry's
    /// worker-unbond guard reads it so a bond cannot be released while any
    /// audit that may still slash it is open.
    #[pallet::storage]
    #[pallet::getter(fn open_audit_work_by_worker)]
    pub type OpenAuditWorkByWorker<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Committee votes on a pending audit, keyed by
    /// (task, worker, epoch, shard). Each entry is (voter, passed, score_bps).
    #[pallet::storage]
    #[pallet::getter(fn audit_votes)]
    pub type AuditVotes<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Blake2_128Concat, u32>, // epoch
            NMapKey<Blake2_128Concat, u16>, // shard_index
        ),
        BoundedVec<(T::AccountId, bool, u16), T::MaxAuditVotes>,
        ValueQuery,
    >;

    /// P1: the committee SAMPLED for one audit, keyed by the audit's digest
    /// (`audit_key`). Drawn once, when the delayed beacon resolves the audit
    /// selection, from the bonded verifier pool — NOT from the block
    /// producers. Absent = no committee could be drawn (see
    /// `AuditCommitteeUnavailable`), which is a coverage failure, never a
    /// pass.
    #[pallet::storage]
    #[pallet::getter(fn audit_committee_members)]
    pub type AuditCommittees<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], BoundedVec<T::AccountId, T::MaxAuditVotes>>;

    /// Legacy S4 per-cohort norm index. Spec 39 never writes or scores it;
    /// epoch cleanup only drains pre-upgrade entries. The storage declaration
    /// remains so the runtime can decode existing state without a migration.
    #[pallet::storage]
    #[pallet::getter(fn cohort_norms)]
    pub type CohortState<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // epoch
            NMapKey<Blake2_128Concat, u16>, // shard_index
        ),
        BoundedVec<(T::AccountId, u128), T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    /// S3.3: a settled audit's verdict and the votes behind it, retained
    /// for the challenge window.
    ///
    /// `close_audit_vote` CLEARS the live vote maps, so without this there
    /// is nothing left to hold the original committee accountable with — a
    /// fraud proof that cannot name who voted wrongly cannot slash anyone,
    /// which is the entire point of S3.3.
    ///
    /// Pruned when the challenge window closes; a challenge opened inside
    /// the window keeps it alive until adjudication.
    #[pallet::storage]
    #[pallet::getter(fn settled_audit_votes)]
    pub type SettledAuditVotes<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        (
            bool, // settled verdict
            BoundedVec<(T::AccountId, bool), T::MaxAuditVotes>,
            BlockNumberFor<T>, // challenge deadline
        ),
    >;

    /// Winning-side score for a provisional base verdict.
    ///
    /// A determinate base vote is not applied to Rewards until its challenge
    /// window closes. Keeping the score separately lets call 15 finalize the
    /// verdict exactly once without changing the existing
    /// `SettledAuditVotes` SCALE layout.
    #[pallet::storage]
    #[pallet::getter(fn settled_audit_score)]
    pub type SettledAuditScores<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], u16, OptionQuery>;

    /// Complete base committee retained through the challenge lifecycle.
    ///
    /// `SettledAuditVotes` contains only reveals, which is insufficient for a
    /// disjoint second opinion: a base member that withheld must not be drawn
    /// again. This additive map avoids changing that public stored tuple.
    #[pallet::storage]
    #[pallet::getter(fn settled_audit_committee)]
    pub type SettledAuditCommittees<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        BoundedVec<T::AccountId, T::MaxAuditVotes>,
        OptionQuery,
    >;

    /// S3.3: an open challenge against a settled verdict —
    /// `(challenger, the verdict being disputed)`.
    ///
    /// The challenger must be a BONDED VERIFIER, and that bond is the skin
    /// in the game: a failed challenge slashes it. This deliberately reuses
    /// the verifier bond rather than introducing a separate challenge
    /// deposit — only parties who have already staked to verify may dispute
    /// a verdict, and the slashing machinery already exists and is already
    /// protected from instant-unbond escape (A2).
    #[pallet::storage]
    #[pallet::getter(fn audit_challenge)]
    pub type AuditChallenges<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], (T::AccountId, bool)>;

    /// Number of successfully opened challenge committees for a provisional
    /// base verdict.
    ///
    /// The counter survives an inconclusive attempt and is mixed into the
    /// next committee draw while the base audit beacon stays fixed. It is
    /// removed whenever the base verdict reaches a terminal result.
    #[pallet::storage]
    #[pallet::getter(fn audit_challenge_attempts)]
    pub type AuditChallengeAttempts<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], u32, ValueQuery>;

    /// Enumerable challenge work for off-chain verifier committees.
    ///
    /// `AuditChallenges` is keyed by a one-way digest, so its map keys cannot
    /// tell a verifier which worker/epoch reveal to re-execute. Keep the
    /// original audit coordinates in a bounded per-task queue until
    /// `close_audit_challenge` adjudicates the second vote.
    #[pallet::storage]
    #[pallet::getter(fn open_audit_challenges)]
    pub type OpenAuditChallenges<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<AuditRequestOf<T>, T::MaxTaskAuditEntries>,
        ValueQuery,
    >;

    /// P2b: the DELAYED audit beacon pinned for one audit, keyed by
    /// `audit_key`. Written in the same pass that draws the committee.
    ///
    /// This is what both the audited worker and the committee feed to
    /// `audit_step_indices` to agree on which transcript steps are probed.
    /// It is stored rather than recomputed because `AuditEntropy` keeps
    /// moving: a verifier recomputing it a few blocks later would derive
    /// different steps from the worker and reject an honest reveal.
    ///
    /// Absent = the delayed beacon has not resolved yet, so no transcript
    /// check is possible for this audit.
    ///
    /// Value is `(beacon, num_leaves)`: the leaf count travels with the
    /// beacon because step indices are taken modulo it, and the alternative
    /// (re-reading the commitment) means scanning a per-task BoundedVec —
    /// there is no per-worker commitment map.
    #[pallet::storage]
    #[pallet::getter(fn audit_beacon)]
    pub type AuditBeacons<T: Config> = StorageMap<_, Blake2_128Concat, [u8; 32], ([u8; 32], u32)>;

    /// P1: `H(domain ‖ voter ‖ audit_key ‖ passed ‖ score ‖ evidence ‖ nonce)`
    /// per committee member.
    ///
    /// Plaintext sequential voting let a later voter simply copy an earlier
    /// one, so the ceil(2c/3) threshold assumed an independence it did not
    /// have. Committing first makes the votes actually independent.
    #[pallet::storage]
    #[pallet::getter(fn audit_vote_commit)]
    pub type AuditVoteCommits<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, [u8; 32], Blake2_128Concat, T::AccountId, [u8; 32]>;

    /// P1: revealed votes `(voter, passed, score_bps)` for one audit.
    #[pallet::storage]
    #[pallet::getter(fn audit_vote_reveals)]
    pub type AuditVoteReveals<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        BoundedVec<(T::AccountId, bool, u16), T::MaxAuditVotes>,
        ValueQuery,
    >;

    /// P1: end of the commit-only phase. A reveal before this block is
    /// rejected, preventing committee members from copying plaintext votes
    /// while peers may still commit. Stored for both base and challenge keys.
    #[pallet::storage]
    #[pallet::getter(fn audit_vote_commit_deadline)]
    pub type AuditVoteCommitDeadlines<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], BlockNumberFor<T>>;

    /// P1: end of the reveal phase. The existing storage name/getter and
    /// value SCALE shape remain unchanged for sidecar compatibility. After
    /// this block, close tallies whatever was revealed.
    #[pallet::storage]
    #[pallet::getter(fn audit_vote_deadline)]
    pub type AuditVoteDeadlines<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], BlockNumberFor<T>>;

    /// P1 LATCH: once the bonded verifier pool has EVER reached
    /// `MinAuditCommitteeSize`, the delegate fallback is closed permanently.
    ///
    /// A plain genesis boolean was the obvious design and is wrong: with the
    /// fallback off, a fresh production chain has no bonded verifiers and
    /// therefore a 0% effective audit rate until seven of them appear —
    /// there is no bootstrap. A latch gives the bootstrap without leaving a
    /// permanent escape hatch back to validator-decided audits.
    #[pallet::storage]
    #[pallet::getter(fn delegate_fallback_closed)]
    pub type DelegateFallbackClosed<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// P1: audits whose committee could not be drawn, kept so operators can
    /// see coverage loss instead of inferring it.
    #[pallet::storage]
    #[pallet::getter(fn audits_without_committee)]
    pub type AuditsWithoutCommittee<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// P1: audits closed without a quorum of revealed votes.
    #[pallet::storage]
    #[pallet::getter(fn inconclusive_audits)]
    pub type InconclusiveAudits<T: Config> = StorageValue<_, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn audit_results)]
    pub type AuditResults<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<AuditResultOf<T>, T::MaxTaskAuditEntries>,
        ValueQuery,
    >;

    /// An inconclusive audit is terminal for this immutable commitment scope.
    /// Keep its tombstone until the owning verified commitment is pruned.
    #[pallet::storage]
    pub type InconclusiveAuditKeys<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], (), OptionQuery>;

    #[pallet::storage]
    pub type EpochSubmissionRange<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        Blake2_128Concat,
        u32,        // task training epoch
        (u64, u64), // (min_block, max_block)
        OptionQuery,
    >;

    #[pallet::storage]
    pub type SubmittedCommitments<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // epoch
            NMapKey<Blake2_128Concat, u16>, // shard_index
        ),
        bool,
        ValueQuery,
    >;

    #[pallet::type_value]
    pub fn DefaultDifficultyK<T: Config>() -> u32 {
        T::MinTrainSteps::get()
    }

    #[pallet::storage]
    #[pallet::getter(fn current_difficulty_k)]
    pub type CurrentDifficultyK<T: Config> =
        StorageValue<_, u32, ValueQuery, DefaultDifficultyK<T>>;

    #[pallet::type_value]
    pub fn DefaultDpBudgetLimit<T: Config>() -> u64 {
        T::MaxDpBudgetMilli::get()
    }

    /// Active declared-policy budget ceiling in milli-epsilon (`0` = enforcement
    /// disabled). Configured at genesis (dev/local chains set `0`; production
    /// leaves it at the strict `Config::MaxDpBudgetMilli` default) — the same
    /// one-binary/two-policies pattern as [`AllowDemoParams`].
    #[pallet::storage]
    #[pallet::getter(fn dp_budget_limit_milli)]
    pub type DpBudgetLimit<T: Config> = StorageValue<_, u64, ValueQuery, DefaultDpBudgetLimit<T>>;

    /// Cumulative conservative declared-policy charge in milli-epsilon per
    /// `(worker, task)` pair (M7). The budget is intentionally scoped per
    /// task — a task defines one dataset/model engagement, and a fresh task
    /// starts a fresh ceiling — rather than folded into the global
    /// `WorkerRecord` (which is a per-worker baseline, not per-task; a
    /// per-task map also prunes naturally with the task).
    ///
    /// There is deliberately NO intra-task reset/refund path: the Python
    /// `RDPAccountant` tracks the local declared-policy projection off-chain,
    /// and an on-chain reset would let a worker launder a charged budget by
    /// re-running the same submissions under a fresh counter. Recovery happens
    /// by opening a new task, not by resetting this map. These counters do not
    /// attest that DP-SGD ran.
    #[pallet::storage]
    #[pallet::getter(fn dp_budget_spent_milli)]
    pub type DpBudgetSpentMilli<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        u64,
        ValueQuery,
    >;

    /// Whether commitments MUST carry the PoTT binding (`transcript_meta`)
    /// to be accepted (P2a of docs/FLPOW_SECURITY.md S1). Genesis-configured,
    /// so one runtime binary serves a permissive dev chain and a strict
    /// production chain.
    ///
    /// Defaults to `false` so the existing devnet keeps running while the
    /// worker side rolls out. A chain that leaves it `false` has NO
    /// compute-integrity guarantee — a commitment without a transcript is
    /// unauditable, and the audit path must remain `INCONCLUSIVE` rather than
    /// inventing either a worker `FAIL` or `PASS`. Production genesis sets it
    /// `true`.
    #[pallet::storage]
    #[pallet::getter(fn require_transcript)]
    pub type RequireTranscript<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// Whether every accepted commitment must carry V2.1 vector metadata
    /// whose `payload_root` is present and non-zero (FL-005). The field stays
    /// optional in the stored commitment so pre-v4 SCALE values remain
    /// decodable; production genesis turns this policy on and thereby rejects
    /// legacy V1/V2 submissions at verification time.
    #[pallet::storage]
    #[pallet::getter(fn require_payload_root)]
    pub type RequirePayloadRoot<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// FL-002: next audit-policy id. Policy 0 is the genesis default.
    #[pallet::storage]
    #[pallet::getter(fn audit_policy_count)]
    pub type AuditPolicyCount<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// FL-002: registered PoTT audit-execution policies.
    #[pallet::storage]
    #[pallet::getter(fn audit_policy)]
    pub type AuditPolicies<T: Config> =
        StorageMap<_, Blake2_128Concat, u32, AuditExecutionPolicyData, OptionQuery>;

    /// FL-002: genesis default policy id. ``None`` = this chain has no
    /// calibrated default; a production chain must reject that posture.
    #[pallet::storage]
    #[pallet::getter(fn default_audit_policy)]
    pub type DefaultAuditPolicy<T: Config> = StorageValue<_, u32, OptionQuery>;

    /// FL-002: task -> policy id. May only be assigned while the task is
    /// `Pending`; once assigned, the policy is immutable for the task.
    #[pallet::storage]
    #[pallet::getter(fn task_audit_policy)]
    pub type TaskAuditPolicies<T: Config> =
        StorageMap<_, Blake2_128Concat, flchain_task_registry::TaskId, u32, OptionQuery>;

    /// FL-002: the policy id snapshotted when one audit was scheduled, keyed
    /// by the same `audit_key` as the committee votes. Verifiers read ε from
    /// here + [`AuditPolicies`], never from a local environment variable.
    #[pallet::storage]
    #[pallet::getter(fn audit_policy_snapshot)]
    pub type AuditPolicySnapshots<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], u32, OptionQuery>;

    /// SHA-256 digest of the exact signed remote audit-reveal envelope.
    ///
    /// The worker commits this immutable, content-addressed binding only
    /// after the audit's beacon, execution policy and non-empty committee are
    /// frozen. Verifiers and any later challenge committee therefore fetch
    /// and re-execute the same bytes. The digest is retained through the
    /// challenge window and removed only when the audit reaches a terminal
    /// PASS, FAIL or INCONCLUSIVE outcome.
    #[pallet::storage]
    #[pallet::getter(fn audit_reveal_digest)]
    pub type AuditRevealDigests<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], [u8; 32], OptionQuery>;

    /// spec 47: per-worker count of audits that closed INCONCLUSIVE because
    /// the worker never committed an [`AuditRevealDigests`] entry inside the
    /// committee's commit window — the attributable half of an inconclusive
    /// close.
    ///
    /// A saturating `u32`: deliberately cumulative rather than decaying,
    /// because what matters is the total pattern (a worker whose miss count
    /// keeps climbing is paying the observer's shared offence schedule per
    /// audited miss AND sinking its reliability EMA). Decay lives in the
    /// reliability score itself, which `note_worker_audit` moves back up on
    /// later passing audits; this map stays the operator-visible evidence
    /// ledger.
    ///
    /// Additive storage; a spec-46 chain reads it as all-zero until the
    /// first post-upgrade miss (drain-and-reset per docs/COMPAT.md).
    #[pallet::storage]
    #[pallet::getter(fn missed_audit_reveals)]
    pub type MissedAuditReveals<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Per-commitment audit collateral, keyed by `audit_key`, reserved under
    /// `COMMITMENT_COLLATERAL_ID` until that commitment's own audit fate is
    /// final. `take` on every exit makes release/forfeit happen exactly once.
    #[pallet::storage]
    #[pallet::getter(fn commitment_collateral_of)]
    pub type CommitmentCollaterals<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        (T::AccountId, flchain_task_registry::BalanceOf<T>),
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        WorkerRecordUpdated {
            worker: T::AccountId,
        },
        CommitmentVerified {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            should_audit: bool,
            audit_score_parts: u32,
        },
        AuditScheduled {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        },
        /// P1: a committee member committed to a verdict (still hidden).
        AuditVoteCommitted {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            voter: T::AccountId,
        },
        /// P1: a verification committee was sampled from the bonded verifier
        /// pool or snapshotted from the bootstrap delegate fallback.
        /// S3.3: a settled audit verdict is under dispute; a larger second
        /// committee is now voting on the same material.
        AuditVerdictChallenged {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            challenger: T::AccountId,
            disputed_verdict: bool,
        },
        /// S3.3: the challenge was adjudicated. `upheld = Some(true)` means
        /// the original verdict stood and the challenger was slashed;
        /// `Some(false)` means it was overturned and the original majority
        /// was slashed; `None` means the second committee failed to reach
        /// quorum, which slashes NOBODY.
        AuditChallengeResolved {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            challenger: T::AccountId,
            upheld: Option<bool>,
        },
        /// Legacy S4 event retained at its existing metadata discriminant.
        /// Runtime spec 39 does not emit it.
        CohortAnomaliesFlagged {
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            shard_index: u16,
            flagged: u32,
            cohort: u32,
        },
        AuditCommitteeDrawn {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            size: u32,
        },
        /// P1: NO committee could be drawn — the verifier pool is below
        /// `MinAuditCommitteeSize` and the delegate fallback latch is closed.
        /// The audit stays PENDING; it is never silently passed. This is a
        /// coverage failure operators must act on.
        AuditCommitteeUnavailable {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            pool_size: u32,
        },
        /// P1: an audit closed without a quorum of revealed votes.
        AuditInconclusive {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            revealed: u32,
        },
        /// Invariant: a VRF-selected audit could NOT be scheduled because the
        /// task's pending-audit buffer is full. The audit will not run —
        /// operators must drain the buffer (resolve pending audits) or the
        /// task's effective audit rate silently drops toward zero.
        AuditDropped {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        },
        AuditResolved {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        },
        AuditVoteCast {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            voter: T::AccountId,
            passed: bool,
        },
        DifficultyAdjusted {
            epoch: u32,
            previous_k: u32,
            new_k: u32,
            observed_round_time_ms: u64,
        },
        VerifiedCommitmentsPruned {
            task_id: flchain_task_registry::TaskId,
            before_epoch: u32,
            removed: u32,
        },
        TaskEpochAdvanced {
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        },
        AuditResultsPruned {
            task_id: flchain_task_registry::TaskId,
            before_epoch: u32,
            removed: u32,
        },
        /// A verified commitment charged the worker's on-chain DP budget for
        /// its task (M7). Emitted only while enforcement is enabled
        /// (`DpBudgetLimit > 0`).
        DpBudgetCharged {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            round_epsilon_milli: u64,
            total_spent_milli: u64,
        },
        /// FL-002: a PoTT audit-execution policy was registered on-chain.
        AuditPolicyStored {
            policy_id: u32,
        },
        /// FL-002: a task was pinned to one audit-execution policy. The
        /// assignment is immutable once the task leaves `Pending`.
        TaskAuditPolicyAssigned {
            task_id: flchain_task_registry::TaskId,
            policy_id: u32,
        },
        /// FL-002: an audit snapshotted the policy that governs its votes.
        AuditPolicySnapshotted {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            policy_id: u32,
        },
        /// A base committee reached a determinate but still challengeable
        /// verdict. Worker-facing rewards/reliability state is deliberately
        /// untouched until call 15 or a determinate challenge adjudication.
        AuditVerdictSettled {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        },
        /// FL protocol V5: the audited worker pinned the exact signed reveal
        /// bytes that the base and challenge committees must re-execute.
        AuditRevealCommitted {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            reveal_digest: [u8; 32],
        },
        /// spec 46: the permissionless empty-epoch skip advanced a task
        /// whose previous epoch carried ZERO verified commitments past its
        /// `EmptyEpochGraceBlocks` window. `skipped_epoch` is the epoch
        /// that produced nothing; `epoch` is the task's new epoch.
        EmptyTaskEpochSkipped {
            task_id: flchain_task_registry::TaskId,
            skipped_epoch: u32,
            epoch: u32,
        },
        /// spec 47: an audit closed INCONCLUSIVE because the audited worker
        /// never committed its `AuditRevealDigests` entry inside the
        /// committee's commit window — the attributable half of an
        /// inconclusive close. The miss uses the observer's shared offence
        /// schedule (or configured bond fallback) plus a reliability
        /// decrement; `misses` is the worker's cumulative
        /// `MissedAuditReveals` count after this close. Still not a FAIL:
        /// no re-execution evidence exists either way.
        AuditRevealMissed {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            misses: u32,
        },
        CommitmentCollateralLocked {
            worker: T::AccountId,
            key: [u8; 32],
            amount: flchain_task_registry::BalanceOf<T>,
        },
        CommitmentCollateralReleased {
            worker: T::AccountId,
            key: [u8; 32],
            amount: flchain_task_registry::BalanceOf<T>,
        },
        CommitmentCollateralForfeited {
            worker: T::AccountId,
            key: [u8; 32],
            amount: flchain_task_registry::BalanceOf<T>,
        },
        /// Spec 57: `leader` submitted `leaves` worker-signed commitments for
        /// one task epoch in a single transaction. Each leaf also emits its
        /// own `CommitmentVerified`.
        CommitmentBatchSubmitted {
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            leader: T::AccountId,
            leaves: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TaskNotFound,
        /// Unused since spec 44 (ADR 0055): tasks no longer carry RSA public
        /// parameters. Kept so later error indices stay stable.
        PublicParamsMissing,
        WorkerMismatch,
        TooManyVerifiedCommitments,
        /// Unused since spec 44 (ADR 0055); kept for stable error indices.
        InvalidPublicParams,
        /// Unused since spec 44 (ADR 0055); kept for stable error indices.
        InvalidBigUintEncoding,
        ModelMismatch,
        VerificationProfileMismatch,
        SketchMetadataMissing,
        SketchMetadataInvalid,
        ParamsIdMismatch,
        /// Unused since spec 44 (ADR 0055): there is no RSA setup ceremony to
        /// bind. Kept for stable error indices.
        CeremonyBindingInvalid,
        /// The committed DP policy is degenerate (zero sample rate, sample
        /// rate above 1000 milli, zero clip norm, or an unsupported
        /// accountant id).
        DpPolicyInvalid,
        /// The conservative on-chain declared-policy charge for this submission
        /// would exceed the worker's remaining budget for the task.
        DpBudgetExhausted,
        /// V2.1 vector metadata is malformed (zero vector_len/chunk_count,
        /// unknown quantization version, zero payload_root, or metadata on a
        /// V1 commitment).
        VectorMetaInvalid,
        /// P2a: the PoTT binding is present but unusable by an auditor (zero
        /// root, leaf count disagreeing with `num_steps`, or an out-of-range
        /// `scale_log2`).
        TranscriptMetaInvalid,
        /// P2a: this chain runs with `RequireTranscript` and the commitment
        /// carried no PoTT binding.
        TranscriptMetaMissing,
        EpochMismatch,
        TaskNotAssigned,
        WorkerNotAssigned,
        InsufficientSteps,
        UnknownShard,
        // The next five are unused since spec 44 removed the VSS proofs
        // (ADR 0055). They stay so later error indices are stable.
        RangeProofMismatch,
        RangeProofInvalid,
        ModProofMismatch,
        ModProofInvalid,
        PublicValueOutOfRange,
        DpAttestationInvalid,
        DpSigmaTooLow,
        DpSigmaTooHigh,
        InvalidNumSamples,
        WorkerRecordMissing,
        /// Legacy worker-record encoding is outside its accepted range.
        InvalidWorkerRecordStats,
        /// Legacy error retained at its existing metadata discriminant.
        /// Runtime spec 39 does not reject commitments by norm telemetry.
        StatisticalAnomaly,
        VrfKeyMissing,
        VrfProofInvalid,
        TooManyPendingAudits,
        TooManyAuditResults,
        AuditNotFound,
        DuplicateCommitment,
        /// Epoch advancement requires at least one verified commitment in the
        /// task's current epoch.
        EpochNotComplete,
        /// Audit votes may only be cast by current audit-committee members.
        NotCommitteeMember,
        /// The committee member already voted on this audit.
        DuplicateAuditVote,
        /// The per-audit vote buffer is full.
        TooManyAuditVotes,
        /// Permissionless pruning must wait for the retention window; only
        /// epochs older than `task.epoch - PruneRetentionEpochs` may be pruned.
        RetentionNotElapsed,
        /// A registered VRF key is immutable. Rotating it after observing the
        /// delayed DP beacon would enable key/beacon grinding.
        VrfKeyAlreadyRegistered,
        /// `advance_task_epoch` is the LEGACY V1 epoch path. V2Sketch task
        /// epochs advance only through Aggregation round finalization —
        /// cranking them here would run the task epoch ahead of the live
        /// round and strand it (spec 18; observed live before the gate).
        EpochAdvanceProfileMismatch,
        /// P1: a committee was sampled for this audit, so the plaintext
        /// `vote_audit` path is closed — use commit/reveal.
        CommitRevealRequired,
        /// P1: the audit's commit/reveal window has closed.
        AuditVoteClosed,
        /// P1: the audit's commit/reveal window is still open.
        AuditVoteOpen,
        /// P1: revealing without a prior commitment.
        AuditVoteNotCommitted,
        /// S3.3: only a bonded verifier may dispute a verdict — the bond is
        /// what makes a wrong challenge cost something.
        NotBondedVerifier,
        /// S3.3: the challenge window for this verdict has closed.
        ChallengeWindowClosed,
        /// S3.3: a challenge against this verdict is already being
        /// adjudicated.
        ChallengeAlreadyOpen,
        /// S3.3: the audited worker cannot challenge the verdict on itself —
        /// a free re-roll of a FAIL is not accountability.
        SelfChallenge,
        /// S3.3: the verifier pool cannot supply a challenge committee
        /// larger than the original one. The challenge is REFUSED rather
        /// than opened and left unadjudicable.
        ChallengeCommitteeUnavailable,
        /// P1: the reveal does not match the committed hash.
        AuditVoteMismatch,
        /// Slice 0 (docs/FLPOW_SECURITY.md): the self-reported `num_steps`
        /// exceeds `MaxTrainSteps`. Previously unbounded — the PoTT audit
        /// derives step indices modulo k, so an absurd k dilutes the audited
        /// fraction to nothing.
        ExcessiveSteps,
        /// Invariant: the submitter holds a (persistent) task assignment but is
        /// no longer a REGISTERED worker — `deregister_worker` dropped its
        /// capabilities and the unbonding path releases its bond, so it has
        /// no stake left to slash. Re-register to keep submitting.
        WorkerNotRegistered,
        /// FL-007: a production chain with `RequireTranscript` cannot verify
        /// a contribution unless the worker's dataset commitment covers the
        /// submitted epoch. Missing dataset commitment = unauditable.
        DatasetCommitmentMissing,
        /// FL-007: `num_samples` is self-reported and bounded above by the
        /// chain's committed `n_records` for this task/epoch. A worker cannot
        /// claim more samples than the dataset it pre-committed.
        NumSamplesExceedsDatasetCommitment,
        /// FL-002: the referenced audit-execution policy does not exist.
        AuditPolicyNotFound,
        /// FL-002: audit-execution policy fields are degenerate.
        InvalidAuditPolicy,
        /// FL-002: a task's audit policy is immutable after assignment.
        TaskAuditPolicyLocked,
        /// FL-002: the policy id counter cannot allocate another id.
        TooManyAuditPolicies,
        /// FL-002: only the task creator (or Root) may assign the task's
        /// audit policy, and only while the task is still Pending.
        NotTaskOwner,
        /// S3.3: the bounded per-task challenge work queue is full.
        TooManyOpenChallenges,
        /// S3.3: the configured number of second-opinion attempts has already
        /// been consumed. Normally the last inconclusive close finalizes the
        /// provisional base verdict, so this also guards inconsistent legacy
        /// or partially migrated state.
        ChallengeAttemptsExhausted,
        /// Spec 33: the plaintext call-4 ABI is retained for compatibility,
        /// but every invocation is rejected. Only calls 8–10 may resolve a
        /// base audit.
        LegacyAuditVoteRetired,
        /// P1: reveals are forbidden during the commit-only phase.
        AuditRevealPhaseNotOpen,
        /// The task creator requested completion. Work admitted before the
        /// request may drain, but no new commitment can enter afterwards.
        TaskCompletionPending,
        /// FL protocol V5: an all-zero digest cannot identify reveal bytes.
        InvalidAuditRevealDigest,
        /// FL protocol V5: this audit already committed different immutable
        /// reveal bytes. Exact retries are accepted; replacement is not.
        AuditRevealDigestConflict,
        /// The shard's immutable assignment set is smaller than the runtime's
        /// protocol-6 threshold cohort requirement. This can only arise from
        /// legacy pre-spec-38 state or corrupt storage; never accept work into
        /// a round that the secure aggregation path cannot unmask.
        InsufficientShardCohort,
        /// spec 46: `skip_empty_task_epoch` refused — the task's CURRENT
        /// epoch already carries at least one verified commitment, so only
        /// the normal advance path (V1 crank / aggregation barrier) may
        /// move it. The skip exists strictly for epochs that produced
        /// nothing.
        EpochNotEmpty,
        /// spec 46: the current epoch is still inside its
        /// `EmptyEpochGraceBlocks` submission window measured from
        /// `TaskEpochStartedAt`; the empty-epoch skip is not yet allowed.
        EpochGraceNotElapsed,
        /// spec 46: the task's current-epoch start stamp is missing — the
        /// task predates `TaskEpochStartedAt` or is unmigrated state. An
        /// unknown epoch age is never proof of staleness: fail closed.
        EpochStartUnknown,
        /// spec 48 (ADR 0059): the commitment's PoTT binding fixes
        /// `num_steps`, so the self-reported `num_samples` may not exceed
        /// `num_leaves * MaxBatchSizePerStep` — the per-step batch ceiling
        /// the audit's reveal budget already implies. A worker can no longer
        /// claim `n_records` samples while training tiny batches.
        NumSamplesExceedsStepBudget,
        WorkerBondInsufficient,
        /// The worker's free balance cannot earmark this commitment's audit
        /// collateral, or the task's collateral is unknown or overflows.
        InsufficientCommitmentCollateral,
        /// Spec 55: the oldest queued audit selection is more than
        /// `MaxAuditSelectionLagBlocks` overdue; retry in a later block.
        /// Appended last so existing error indices stay stable.
        AuditQueueCongested,
        /// Spec 57: a commitment batch carried no leaves.
        EmptyCommitmentBatch,
        /// Spec 57: a batched leaf's signature does not verify against its
        /// worker's account over `batch_leaf_message`.
        InvalidLeafSignature,
        /// Spec 57: a batched leaf names another task or epoch than the
        /// batch, or carries a submission height or a VRF output (both must
        /// be zero; the chain fills in the height).
        BatchLeafMismatch,
        /// Spec 57: only a worker assigned to the task may submit its batch.
        BatchLeaderNotAssigned,
        /// Release eligible history with the permissionless pruning calls.
        CommitmentHistoryFull,
        /// Drain mixed legacy state or repair a missing/duplicate page before continuing.
        CommitmentHistoryInconsistent,
    }

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        /// Active DP budget ceiling in milli-epsilon (`0` disables). Dev and
        /// local chain specs set `0`; production omits it so it defaults to
        /// the strict `Config::MaxDpBudgetMilli`.
        pub dp_budget_limit_milli: u64,
        /// Whether commitments must carry the PoTT binding (P2a). Dev/local
        /// chain specs leave this `false` while the worker side rolls out;
        /// production genesis sets it `true` — without it the chain has no
        /// compute-integrity guarantee at all.
        pub require_transcript: bool,
        /// Whether commitments must bind a non-zero masked-payload Merkle
        /// root (FL-005). Dev/local chains may explicitly leave this `false`;
        /// production genesis must set it `true`.
        pub require_payload_root: bool,
        /// FL-002: calibrated default PoTT audit-execution policy. Production
        /// specs must provide one; dev/local specs may leave it `None`.
        pub default_audit_policy: Option<AuditExecutionPolicyData>,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                dp_budget_limit_milli: T::MaxDpBudgetMilli::get(),
                require_transcript: false,
                require_payload_root: false,
                default_audit_policy: None,
                _config: Default::default(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            DpBudgetLimit::<T>::put(self.dp_budget_limit_milli);
            RequireTranscript::<T>::put(self.require_transcript);
            RequirePayloadRoot::<T>::put(self.require_payload_root);
            if let Some(policy) = self.default_audit_policy.as_ref() {
                assert!(
                    Pallet::<T>::audit_policy_is_valid(policy),
                    "invalid default PoTT audit policy in genesis"
                );
                AuditPolicyCount::<T>::put(1);
                AuditPolicies::<T>::insert(0, *policy);
                DefaultAuditPolicy::<T>::put(0);
            }
        }
    }

    /// Union of parties still liable for this base audit, including both
    /// challenge attempts. 7 + 2 * (14 + 1) = 37 in the runtime; bounded at 128.
    #[pallet::storage]
    pub type AuditLiableVerifiers<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        BoundedVec<T::AccountId, frame_support::traits::ConstU32<128>>,
        ValueQuery,
    >;

    #[pallet::storage]
    pub type OpenVerifierLiabilities<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Spec 57: the per-transaction context `submit_commitment` and
    /// `submit_commitment_batch` admit commitments against.
    pub(crate) struct SubmissionScope<T: Config> {
        task_id: flchain_task_registry::TaskId,
        task: flchain_task_registry::TrainingTaskOf<T>,
        assignments: BoundedVec<
            flchain_task_registry::ShardAssignmentOf<T>,
            <T as flchain_task_registry::Config>::MaxAssignmentsPerTask,
        >,
        dp_budget_limit: u64,
        require_transcript: bool,
        require_payload_root: bool,
        min_train_steps: u32,
        submission_block: u64,
        submission_context_hash: [u8; 32],
    }

    /// How a commitment's origin is authenticated.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum AdmissionProof {
        /// The worker signed the extrinsic; its VRF proof is checked.
        Vrf,
        /// The caller already verified the worker's batch-leaf signature.
        LeafSignature,
    }

    /// What `admit_commitment` decided, for `record_commitment`.
    pub(crate) struct Admitted {
        dp_charge: Option<(u64, u64)>,
        should_audit: bool,
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
            let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            let pinned = Self::pin_audit_selection_entropy(now);
            let budget = T::AuditResolutionBudget::get();
            pinned.saturating_add(Self::drain_audit_selections(now, budget))
        }

        fn on_idle(_n: BlockNumberFor<T>, remaining_weight: Weight) -> Weight {
            let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            Self::drain_audit_selections(now, remaining_weight)
        }

        fn on_runtime_upgrade() -> Weight {
            crate::migrations::v1::migrate::<T>()
        }

        fn integrity_test() {
            let worst_item = <T as Config>::WeightInfo::audit_queue_step()
                .saturating_add(<T as Config>::WeightInfo::resolve_audit_selection(true))
                .saturating_add(<T as Config>::WeightInfo::bootstrap_committee());
            assert!(T::MaxArchivedCommitmentEpochs::get() >= T::PruneRetentionEpochs::get());
            assert!(
                T::MaxTaskAuditEntries::get()
                    >= T::MaxVerifiedCommitmentsPerTask::get()
                        .saturating_mul(T::MaxArchivedCommitmentEpochs::get().saturating_add(1))
            );
            assert!(
                T::AuditResolutionBudget::get().all_gte(
                    <T as Config>::WeightInfo::audit_queue_base().saturating_add(worst_item)
                ),
                "AuditResolutionBudget must fit one selected audit, or the queue can stall"
            );
            assert!(
                T::MaxBatchLeaves::get() >= 1
                    && T::MaxBatchLeaves::get() <= T::MaxVerifiedCommitmentsPerTask::get(),
                "MaxBatchLeaves must be in 1..=MaxVerifiedCommitmentsPerTask"
            );
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        // Call index 0 was `set_public_params`, removed in spec 44 together
        // with the VSS public parameters (ADR 0055). Do not reuse it.

        #[pallet::call_index(1)]
        #[pallet::weight(<T as Config>::WeightInfo::update_worker_record())]
        pub fn update_worker_record(
            origin: OriginFor<T>,
            worker: T::AccountId,
            avg_norm_quantized: u128,
            std_norm_quantized: u128,
        ) -> DispatchResult {
            ensure_root(origin)?;
            // Preserve the pre-spec-39 encoding boundary. Both the exact
            // sentinel and populated values are inert compatibility telemetry,
            // not verified onboarding state or audit-selection controls.
            ensure!(
                std_norm_quantized < MAX_WORKER_STD_QUANTIZED
                    || std_norm_quantized == NO_BASELINE_STD_SENTINEL,
                Error::<T>::InvalidWorkerRecordStats
            );
            let existing_vrf_key = WorkerRecords::<T>::get(&worker).and_then(|r| r.vrf_public_key);
            WorkerRecords::<T>::insert(
                &worker,
                WorkerRecord {
                    avg_norm_quantized,
                    std_norm_quantized,
                    vrf_public_key: existing_vrf_key,
                },
            );
            Self::deposit_event(Event::WorkerRecordUpdated { worker });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_commitment())]
        // Transactional: all submission side-effects commit or roll back together.
        #[frame_support::transactional]
        pub fn submit_commitment(
            origin: OriginFor<T>,
            commitment: GradientCommitmentOf<T>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(commitment.worker == who, Error::<T>::WorkerMismatch);
            Self::ensure_not_submitted(&commitment)?;
            let scope = Self::submission_scope(commitment.task_id)?;
            // Invariant: the VRF proof binds the submission to the parent block
            // hash, so stale proofs fail verification and must be retried.
            let admitted = Self::admit_commitment(
                &scope,
                &commitment,
                AdmissionProof::Vrf,
                commitment.vrf_output.pre_output,
            )?;
            Self::store_verified_commitments(
                &scope,
                commitment.epoch,
                sp_std::vec![commitment.clone()],
            )?;
            Self::record_commitment(&scope, &commitment, admitted);
            Ok(())
        }

        /// Spec 57 (ADR 0094): submit up to `MaxBatchLeaves` commitments of
        /// one task epoch in a single transaction.
        ///
        /// Each leaf is signed by its own worker over
        /// [`crate::batch_leaf_message`] and passes every admission check of
        /// `submit_commitment` except the VRF proof, which the signature
        /// replaces: dedup, assignment and cohort, registration and bond, DP
        /// policy and budget, dataset bound, the full field verification, its
        /// own audit collateral and its own delayed audit selection. What
        /// the batch saves is the VRF check and the once-per-transaction work
        /// (task, policy and context reads, the verified-commitment vector
        /// rewrite, the submission range). The submitter (`leader`) must be
        /// a worker assigned to the task; it cannot alter a leaf, and a
        /// worker it leaves out can still submit on its own.
        ///
        /// All-or-nothing: one bad leaf rejects the whole batch.
        #[pallet::call_index(21)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_commitment_batch(leaves.len() as u32))]
        #[frame_support::transactional]
        pub fn submit_commitment_batch(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            leaves: BoundedVec<SignedLeafOf<T>, T::MaxBatchLeaves>,
        ) -> DispatchResult {
            let leader = ensure_signed(origin)?;
            ensure!(!leaves.is_empty(), Error::<T>::EmptyCommitmentBatch);
            let scope = Self::submission_scope(task_id)?;
            ensure!(
                scope
                    .assignments
                    .iter()
                    .any(|assignment| assignment.worker_id == leader),
                Error::<T>::BatchLeaderNotAssigned
            );
            let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero());
            let count = leaves.len() as u32;
            let mut verified = Vec::with_capacity(leaves.len());
            for leaf in leaves.into_iter() {
                let commitment = leaf.commitment;
                ensure!(
                    commitment.task_id == task_id
                        && commitment.epoch == epoch
                        && commitment.submitted_at == 0
                        && commitment.vrf_output == Default::default(),
                    Error::<T>::BatchLeafMismatch
                );
                let message = super::batch_leaf_message(
                    T::BatchProtocolVersion::get(),
                    genesis.as_ref(),
                    &commitment,
                );
                ensure!(
                    <T::LeafSignatureFilter as frame_support::traits::Contains<_>>::contains(
                        &leaf.signature
                    ) && leaf.signature.verify(&message[..], &commitment.worker),
                    Error::<T>::InvalidLeafSignature
                );
                Self::ensure_not_submitted(&commitment)?;
                let admitted = Self::admit_commitment(
                    &scope,
                    &commitment,
                    AdmissionProof::LeafSignature,
                    message,
                )?;
                // Record before the next leaf is admitted, so a duplicate or
                // a second leaf of the same worker inside this batch sees
                // the dedup flag and the DP charge of this one.
                Self::record_commitment(&scope, &commitment, admitted);
                verified.push(commitment);
            }
            Self::store_verified_commitments(&scope, epoch, verified)?;
            Self::deposit_event(Event::CommitmentBatchSubmitted {
                task_id,
                epoch,
                leader,
                leaves: count,
            });
            Ok(())
        }

        /// Register (or update) the caller's VRF public key.
        ///
        /// The worker must have an existing `WorkerRecord` (created via
        /// `update_worker_record`). The VRF public key is stored in the
        /// record and used to verify VRF proofs in `submit_commitment`.
        #[pallet::call_index(3)]
        #[pallet::weight(<T as Config>::WeightInfo::register_vrf_key())]
        pub fn register_vrf_key(origin: OriginFor<T>, vrf_public_key: [u8; 32]) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let newly_registered = WorkerRecords::<T>::try_mutate(
                &who,
                |maybe_record| -> Result<bool, DispatchError> {
                    let record = maybe_record
                        .as_mut()
                        .ok_or(Error::<T>::WorkerRecordMissing)?;
                    match record.vrf_public_key {
                        Some(existing) => {
                            ensure!(
                                existing == vrf_public_key,
                                Error::<T>::VrfKeyAlreadyRegistered
                            );
                            Ok(false)
                        }
                        None => {
                            record.vrf_public_key = Some(vrf_public_key);
                            Ok(true)
                        }
                    }
                },
            )?;
            if newly_registered || !VrfKeyRegisteredAt::<T>::contains_key(&who) {
                let registered_at =
                    frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
                VrfKeyRegisteredAt::<T>::insert(&who, registered_at);
                // LOW-9: the recorded beacon is `registered_at +
                // AuditEntropyDelayBlocks` and the VRF key is immutable, so a
                // later governance change to `AuditEntropyDelayBlocks` would
                // leave this stored value stale for already-registered keys.
                // The verification/audit path deliberately recomputes the
                // beacon at audit time instead of reading this record — the
                // record exists for observability/audit tooling, and the
                // freshness guarantee comes from the key's immutability + the
                // recomputed beacon, not from this value (see the storage doc
                // on `VrfKeyBeaconBlock`).
                let delay = T::AuditEntropyDelayBlocks::get().max(1) as u64;
                VrfKeyBeaconBlock::<T>::insert(&who, registered_at.saturating_add(delay));
            }
            Self::deposit_event(Event::WorkerRecordUpdated { worker: who });
            Ok(())
        }

        /// Retired plaintext audit-vote ABI.
        ///
        /// Call index 4 and its SCALE signature remain stable for metadata and
        /// old-client compatibility, but the path is unconditionally closed.
        /// A plaintext vote exposed its verdict while other members could
        /// still choose theirs, and `AuditCommittees == None` previously let
        /// the fallback committee finalize without commit–reveal. Calls 8–10
        /// are now the only base-vote lifecycle.
        #[pallet::call_index(4)]
        #[pallet::weight(<T as Config>::WeightInfo::retired_vote_audit())]
        pub fn vote_audit(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let _ = (task_id, worker, epoch, shard_index, passed, audit_score_bps);
            Err(Error::<T>::LegacyAuditVoteRetired.into())
        }

        /// Process at most one eligible epoch page. Repeat until all eligible
        /// pages are drained. Delayed selection, open votes and disputes pin
        /// their evidence even if the ordinary retention window has passed.
        #[pallet::call_index(5)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_verified_commitments(
            T::MaxVerifiedCommitmentsPerTask::get()
        ))]
        pub fn prune_verified_commitments(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            before_epoch: u32,
        ) -> DispatchResult {
            Self::ensure_root_or_retention_elapsed(origin, task_id, before_epoch)?;
            let pending = PendingAudits::<T>::get(task_id);
            let current_epoch = flchain_task_registry::Pallet::<T>::tasks(task_id).map(|t| t.epoch);
            let mut epochs = ArchivedCommitmentEpochs::<T>::get(task_id);
            let archived = epochs
                .iter()
                .position(|epoch| *epoch < before_epoch)
                .map(|i| epochs.remove(i));
            let mut entries = if let Some(epoch) = archived {
                let page = ArchivedCommitmentPages::<T>::get(task_id, epoch)
                    .ok_or(Error::<T>::CommitmentHistoryInconsistent)?;
                ensure!(
                    !page.is_empty() && page.iter().all(|entry| entry.epoch == epoch),
                    Error::<T>::CommitmentHistoryInconsistent
                );
                page
            } else {
                VerifiedCommitments::<T>::get(task_id)
            };
            // Capture every V2 epoch represented before pruning so an
            // epoch whose last commitment is removed receives an
            // explicit authoritative EMPTY index (rather than an
            // absent key that triggers the legacy fallback).
            let mut v2_epochs = Vec::new();
            for commitment in entries.iter().filter(|commitment| {
                commitment.verification_profile
                    == flchain_task_registry::VerificationProfile::V2Sketch
            }) {
                if !v2_epochs.contains(&commitment.epoch) {
                    v2_epochs.push(commitment.epoch);
                }
            }

            let before = entries.len();
            entries.retain(|commitment| {
                if commitment.epoch >= before_epoch {
                    return true;
                }
                // A challenge committee re-validates the original DP
                // opening and transcript profile from this commitment.
                // Epoch retention must not erase that evidence while a
                // settled verdict is still challengeable or challenged.
                let key = super::audit_key(
                    task_id,
                    &commitment.worker,
                    commitment.epoch,
                    commitment.shard_index,
                );
                let base_pending = pending.iter().any(|audit| {
                    audit.worker == commitment.worker
                        && audit.epoch == commitment.epoch
                        && audit.shard_index == commitment.shard_index
                });
                let retained = base_pending
                    || PendingSelectionsByEpochWorker::<T>::get(
                        commitment.epoch,
                        &commitment.worker,
                    ) > 0
                    || AuditVoteDeadlines::<T>::contains_key(key)
                    || SettledAuditVotes::<T>::contains_key(key)
                    || AuditChallenges::<T>::contains_key(key);
                if !retained {
                    InconclusiveAuditKeys::<T>::remove(key);
                    if current_epoch.is_some_and(|epoch| commitment.epoch < epoch) {
                        SubmittedCommitments::<T>::remove((
                            &commitment.worker,
                            task_id,
                            commitment.epoch,
                            commitment.shard_index,
                        ));
                    }
                }
                retained
            });

            let mut indexes = Vec::new();
            for epoch in v2_epochs {
                let mut shards: BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask> =
                    Default::default();
                for commitment in entries.iter().filter(|commitment| {
                    commitment.epoch == epoch
                        && commitment.verification_profile
                            == flchain_task_registry::VerificationProfile::V2Sketch
                }) {
                    if !shards.contains(&commitment.shard_index) {
                        shards
                            .try_push(commitment.shard_index)
                            .map_err(|_| Error::<T>::TooManyVerifiedCommitments)?;
                    }
                }
                indexes.push((epoch, shards));
            }
            let removed = (before - entries.len()) as u32;
            if let Some(epoch) = archived {
                if entries.is_empty() {
                    ArchivedCommitmentPages::<T>::remove(task_id, epoch);
                } else {
                    epochs
                        .try_push(epoch)
                        .map_err(|_| Error::<T>::CommitmentHistoryFull)?;
                    ArchivedCommitmentPages::<T>::insert(task_id, epoch, entries);
                }
                if epochs.is_empty() {
                    ArchivedCommitmentEpochs::<T>::remove(task_id);
                } else {
                    ArchivedCommitmentEpochs::<T>::insert(task_id, epochs);
                }
            } else if entries.is_empty() {
                VerifiedCommitments::<T>::remove(task_id);
            } else {
                VerifiedCommitments::<T>::insert(task_id, entries);
            }
            for (epoch, shards) in indexes {
                VerifiedV2CommitmentShards::<T>::insert(task_id, epoch, shards);
            }
            Self::deposit_event(Event::VerifiedCommitmentsPruned {
                task_id,
                before_epoch,
                removed,
            });
            Ok(())
        }

        /// Advance an assigned task to its next training epoch.
        ///
        /// Permissionless: any signed account may crank the round counter, but
        /// only once the *current* epoch has produced at least one verified
        /// commitment — the gate is on-chain state, so no trust in the caller
        /// is required. Off-chain round coordination (the aggregator finishing
        /// its unmask/audit) is expected to precede this call; a premature
        /// advance can at worst skip a round, never forge one.
        #[pallet::call_index(6)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_verified_commitments(
            T::MaxVerifiedCommitmentsPerTask::get()
        ))]
        pub fn advance_task_epoch(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let task =
                flchain_task_registry::Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            // Spec 18: V2Sketch epochs advance ONLY via Aggregation round
            // finalization. Without this gate any signed origin with a
            // current-epoch verified commitment could crank the epoch ahead
            // of the live round, permanently stranding it in `Open` (found
            // live by the three-daemon smoke before the client stopped
            // calling it; the chain must not rely on client behaviour).
            ensure!(
                task.verification_profile == flchain_task_registry::VerificationProfile::V1Norm,
                Error::<T>::EpochAdvanceProfileMismatch
            );
            let has_current_epoch_commitment = VerifiedCommitments::<T>::get(task_id)
                .iter()
                .any(|commitment| commitment.epoch == task.epoch);
            ensure!(has_current_epoch_commitment, Error::<T>::EpochNotComplete);
            let epoch = flchain_task_registry::Pallet::<T>::advance_task_epoch_unchecked(task_id)?;
            Self::deposit_event(Event::TaskEpochAdvanced { task_id, epoch });
            Ok(())
        }

        /// Advance an assigned task whose CURRENT epoch has produced no
        /// verified commitments at all, once that epoch has lived past
        /// `Config::EmptyEpochGraceBlocks` — the spec-46 rescue path for
        /// the `RequireTranscript` first-epoch deadlock.
        ///
        /// Why this exists: `commit_task_dataset` coverage starts at
        /// `task.epoch + 1` by design, so on a `RequireTranscript` chain a
        /// fresh task's first epoch can NEVER admit a commitment — every
        /// submission is refused as unauditable, `VerifiedV2CommitmentShards`
        /// stays empty, the aggregation `ShardWithoutCommitments` gate can
        /// never open a round for the epoch, and the epoch barrier can
        /// never complete. The task sat at `params.epoch` forever.
        ///
        /// The gate is deliberately symmetric with `advance_task_epoch`:
        /// that call requires at least one verified commitment in the
        /// current epoch; this one requires EXACTLY ZERO. The skip can
        /// therefore never bypass the commit → aggregate → settle loop of
        /// an epoch that produced work. Empty V2 bootstrap rounds are
        /// closed atomically by the runtime cleanup hook. It is also safe for V1:
        /// the same emptiness check inverts `advance_task_epoch`'s gate.
        ///
        /// The grace window is the anti-churn bound: without it a crank
        /// could skip epochs faster than workers can submit. Permissionless
        /// like every epoch crank — the gate is on-chain state, so no
        /// trust in the caller is required.
        #[pallet::call_index(20)]
        #[pallet::weight(<T as Config>::WeightInfo::skip_empty_task_epoch(
            T::MaxVerifiedCommitmentsPerTask::get()
        ).saturating_add(T::EmptyEpochCleanup::weight()))]
        #[frame_support::transactional]
        pub fn skip_empty_task_epoch(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let task =
                flchain_task_registry::Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssigned
            );
            // A completion request owns the epoch's drain bookkeeping
            // (`drain_epoch == task.epoch` at request time). Skipping past
            // it would strand the frozen drain frontier: every subsequent
            // `open_round` is rejected while `task.epoch != drain_epoch`,
            // so the drain could never finish and the escrow could never
            // unlock. An EMPTY drain epoch is not stuck — the
            // `begin_completion_drain` snapshot records no pending shards
            // and `is_drained` reports it complete, so the task completes
            // through the normal drain path instead of skipping.
            ensure!(
                flchain_task_registry::Pallet::<T>::task_accepts_new_work(task_id),
                Error::<T>::TaskCompletionPending
            );
            let has_current_epoch_commitment = VerifiedCommitments::<T>::get(task_id)
                .iter()
                .any(|commitment| commitment.epoch == task.epoch);
            ensure!(!has_current_epoch_commitment, Error::<T>::EpochNotEmpty);
            // The epoch must have had a fair submission window. An absent
            // stamp means the task predates the map — an unverifiable age
            // is never proof of staleness, so fail closed rather than let
            // anyone churn an epoch that merely looks young.
            let started_at = flchain_task_registry::TaskEpochStartedAt::<T>::get(task_id)
                .ok_or(Error::<T>::EpochStartUnknown)?;
            let grace_end =
                started_at.saturating_add(T::EmptyEpochGraceBlocks::get().saturated_into());
            ensure!(
                frame_system::Pallet::<T>::block_number() >= grace_end,
                Error::<T>::EpochGraceNotElapsed
            );
            let skipped_epoch = task.epoch;
            T::EmptyEpochCleanup::cleanup(task_id, skipped_epoch)?;
            let epoch = flchain_task_registry::Pallet::<T>::advance_task_epoch_unchecked(task_id)?;
            Self::deposit_event(Event::EmptyTaskEpochSkipped {
                task_id,
                skipped_epoch,
                epoch,
            });
            Ok(())
        }

        /// Prune audit results for `task_id` from epochs strictly before
        /// `before_epoch`, reclaiming slots in the per-task `AuditResults`
        /// buffer.
        ///
        /// `resolve_audit` only ever appends to the bounded per-task buffer;
        /// once it fills, every audit resolution fails with
        /// `TooManyAuditResults`, pending audits accumulate until
        /// `TooManyPendingAudits`, and the task permanently rejects new
        /// commitments — the FL pipeline deadlocks. Permissionless once the
        /// retention window has elapsed; Root may prune earlier in emergencies.
        /// P1: commit to an audit verdict without revealing it.
        ///
        /// `commitment` = `audit_vote_commitment(voter, audit_key, policy_id,
        /// passed, score_bps, evidence_hash, nonce)`. `policy_id` comes from
        /// the immutable audit snapshot, so a reveal evaluated under a
        /// different epsilon/runtime policy cannot satisfy the commitment.
        /// Plaintext sequential voting let a later voter copy an earlier one,
        /// so the ceil(2c/3) threshold assumed an independence it did not have.
        #[pallet::call_index(8)]
        #[pallet::weight(<T as Config>::WeightInfo::commit_audit_vote())]
        pub fn commit_audit_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            commitment: [u8; 32],
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            ensure!(
                AuditPolicySnapshots::<T>::contains_key(key),
                Error::<T>::AuditPolicyNotFound
            );
            let committee = AuditCommittees::<T>::get(key)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            ensure!(committee.contains(&voter), Error::<T>::NotCommitteeMember);
            ensure!(
                !AuditVoteCommits::<T>::contains_key(key, &voter),
                Error::<T>::DuplicateAuditVote
            );
            let deadline =
                AuditVoteCommitDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() < deadline,
                Error::<T>::AuditVoteClosed
            );
            AuditVoteCommits::<T>::insert(key, &voter, commitment);
            Self::deposit_event(Event::AuditVoteCommitted {
                task_id,
                worker,
                epoch,
                shard_index,
                voter,
            });
            Ok(())
        }

        /// P1: reveal a previously committed audit verdict.
        #[pallet::call_index(9)]
        #[pallet::weight(<T as Config>::WeightInfo::reveal_audit_vote())]
        pub fn reveal_audit_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
            evidence_hash: Option<[u8; 32]>,
            nonce: [u8; 32],
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let committee = AuditCommittees::<T>::get(key)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            ensure!(committee.contains(&voter), Error::<T>::NotCommitteeMember);
            let commit_deadline =
                AuditVoteCommitDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            let reveal_deadline =
                AuditVoteDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now >= commit_deadline, Error::<T>::AuditRevealPhaseNotOpen);
            ensure!(now < reveal_deadline, Error::<T>::AuditVoteClosed);
            let policy_id =
                AuditPolicySnapshots::<T>::get(key).ok_or(Error::<T>::AuditPolicyNotFound)?;
            let committed =
                AuditVoteCommits::<T>::get(key, &voter).ok_or(Error::<T>::AuditVoteNotCommitted)?;
            let expected = super::audit_vote_commitment(
                &voter,
                &key,
                policy_id,
                passed,
                audit_score_bps,
                &evidence_hash,
                &nonce,
            );
            ensure!(committed == expected, Error::<T>::AuditVoteMismatch);
            AuditVoteReveals::<T>::try_mutate(key, |reveals| -> DispatchResult {
                ensure!(
                    !reveals.iter().any(|(existing, _, _)| existing == &voter),
                    Error::<T>::DuplicateAuditVote
                );
                reveals
                    .try_push((voter.clone(), passed, audit_score_bps))
                    .map_err(|_| Error::<T>::TooManyAuditVotes)?;
                Ok(())
            })?;
            Self::deposit_event(Event::AuditVoteCast {
                task_id,
                worker,
                epoch,
                shard_index,
                voter,
                passed,
            });
            Ok(())
        }

        /// P1: tally an audit once its window closed. Permissionless.
        ///
        /// Reaching quorum resolves the audit as usual. Falling short leaves
        /// it `AuditInconclusive` — NOT a pass — and slashes every member
        /// that committed a vote and never revealed it, which is otherwise
        /// indistinguishable from withholding.
        /// S3.3: dispute a settled audit verdict (docs/FLPOW_SECURITY.md).
        ///
        /// This is what converts the committee from *trusted* to
        /// *accountable*. A colluding majority can still lie — but no longer
        /// undetectably or for free: a larger second committee re-runs the
        /// same retained authenticated reveal, and whichever determinate
        /// side is wrong loses bond.
        ///
        /// The challenger must be a BONDED VERIFIER; its bond is the stake.
        /// A challenge asserts the OPPOSITE of the settled verdict, so it
        /// takes no verdict argument — there is nothing else it could mean.
        #[pallet::call_index(11)]
        #[pallet::weight(<T as Config>::WeightInfo::open_audit_challenge(
            <T as flchain_task_registry::Config>::MaxVerifiers::get(),
            T::MaxTaskAuditEntries::get(),
        ))]
        #[frame_support::transactional]
        pub fn challenge_audit_verdict(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            let challenger = ensure_signed(origin)?;
            ensure!(
                flchain_task_registry::Pallet::<T>::verifier_bond_is_sufficient(&challenger)
                    && !flchain_task_registry::PendingVerifierUnbonds::<T>::contains_key(
                        &challenger
                    ),
                Error::<T>::NotBondedVerifier
            );
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let (settled, _votes, window_end) =
                SettledAuditVotes::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() < window_end,
                Error::<T>::ChallengeWindowClosed
            );
            ensure!(
                !AuditChallenges::<T>::contains_key(key),
                Error::<T>::ChallengeAlreadyOpen
            );
            // The audited worker cannot challenge the verdict on itself: a
            // free option to re-roll a FAIL is not accountability.
            ensure!(challenger != worker, Error::<T>::SelfChallenge);

            let attempts = AuditChallengeAttempts::<T>::get(key);
            let max_attempts = T::MaxChallengeAttempts::get().max(1);
            ensure!(
                attempts < max_attempts,
                Error::<T>::ChallengeAttemptsExhausted
            );
            let attempt = attempts.saturating_add(1);

            let challenge = super::challenge_key(&key);
            // A LARGER committee than the original — the point is to make
            // the second opinion harder to capture than the first.
            let drawn = Self::draw_challenge_committee(
                challenge,
                task_id,
                &worker,
                epoch,
                shard_index,
                &challenger,
                attempt,
            );
            ensure!(drawn, Error::<T>::ChallengeCommitteeUnavailable);

            let requested_at = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            OpenAuditChallenges::<T>::try_mutate(task_id, |entries| {
                entries
                    .try_push(AuditRequestOf::<T> {
                        worker: worker.clone(),
                        task_id,
                        epoch,
                        shard_index,
                        audit_score_parts: 0,
                        requested_at,
                    })
                    .map_err(|_| Error::<T>::TooManyOpenChallenges)
            })?;
            // Count only a fully opened attempt. The extrinsic is
            // transactional, so queue/challenge/counter cannot diverge.
            AuditChallengeAttempts::<T>::insert(key, attempt);
            AuditChallenges::<T>::insert(key, (challenger.clone(), settled));
            Self::deposit_event(Event::AuditVerdictChallenged {
                task_id,
                worker,
                epoch,
                shard_index,
                challenger,
                disputed_verdict: settled,
            });
            Ok(())
        }

        /// S3.3: adjudicate a challenge once its committee's window closed.
        ///
        /// The losing side is slashed: if the second committee overturns the
        /// verdict, every original voter who backed the wrong side loses
        /// bond; if it upholds it, the challenger does. An INCONCLUSIVE
        /// second vote slashes nobody — failing to reach quorum is not
        /// evidence about who was right, and slashing on it would punish
        /// verifier unavailability.
        #[pallet::call_index(12)]
        #[pallet::weight(<T as Config>::WeightInfo::close_audit_challenge(
            T::MaxAuditVotes::get(),
            T::MaxTaskAuditEntries::get(),
        ))]
        #[frame_support::transactional]
        pub fn close_audit_challenge(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let (challenger, disputed) =
                AuditChallenges::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            let challenge = super::challenge_key(&key);
            let deadline =
                AuditVoteDeadlines::<T>::get(challenge).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= deadline,
                Error::<T>::AuditVoteOpen
            );

            let reveals = AuditVoteReveals::<T>::get(challenge);
            let committee = AuditCommittees::<T>::get(challenge)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            // Challenge commits carry the same withholding obligation as the
            // original vote. A member cannot safely learn others' reveals and
            // then disappear without paying the missed-reveal slash.
            for (voter, commitment) in AuditVoteCommits::<T>::iter_prefix(challenge) {
                let _ = commitment;
                if !reveals.iter().any(|(revealed, _, _)| revealed == &voter) {
                    flchain_task_registry::Pallet::<T>::slash_verifier_bond(
                        &voter,
                        T::MissedRevealSlashBps::get(),
                    );
                }
            }
            let members = committee.len() as u32;
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let pass_votes = reveals.iter().filter(|(_, p, _)| *p).count() as u32;
            let fail_votes = reveals.len() as u32 - pass_votes;
            // spec 45: same evidence rule as the base vote — a second
            // committee that could not have re-executed any reveal cannot
            // produce a determinate adjudication either.
            let second_verdict = if !AuditRevealDigests::<T>::contains_key(key) {
                None
            } else if pass_votes >= threshold {
                Some(true)
            } else if fail_votes >= threshold {
                Some(false)
            } else {
                None
            };
            let attempts = AuditChallengeAttempts::<T>::get(key).max(1);
            let attempts_exhausted =
                second_verdict.is_none() && attempts >= T::MaxChallengeAttempts::get().max(1);

            let mut upheld = None;
            if let Some(second) = second_verdict {
                if second == disputed {
                    // Verdict upheld: the challenge was wrong, and a
                    // costless wrong challenge is a griefing vector against
                    // every honest committee.
                    upheld = Some(true);
                    flchain_task_registry::Pallet::<T>::slash_verifier_bond(
                        &challenger,
                        T::FailedChallengeSlashBps::get(),
                    );
                } else {
                    // Verdict OVERTURNED: slash the original voters who
                    // backed it. Voters who dissented are untouched — that
                    // asymmetry is what makes an honest minority safe to be.
                    upheld = Some(false);
                    if let Some((_, votes, _)) = SettledAuditVotes::<T>::get(key) {
                        for (voter, voted) in votes.iter() {
                            if *voted == disputed {
                                flchain_task_registry::Pallet::<T>::slash_verifier_bond(
                                    voter,
                                    T::WrongVerdictSlashBps::get(),
                                );
                            }
                        }
                    }
                }

                // A base quorum is provisional until either the challenge
                // window expires (call 15) or a determinate second committee
                // decides it. Apply exactly one worker-facing result here;
                // never try to "reverse" the irreversible Rewards observer.
                let (score_sum, score_count) = reveals
                    .iter()
                    .filter(|(_, passed, _)| *passed == second)
                    .fold((0u64, 0u64), |(sum, count), (_, _, score)| {
                        (sum.saturating_add(*score as u64), count + 1)
                    });
                let audit_score_bps = (score_sum / score_count.max(1)) as u16;
                Self::finalize_audit(
                    task_id,
                    worker.clone(),
                    epoch,
                    shard_index,
                    second,
                    audit_score_bps,
                )?;
            } else if attempts_exhausted {
                // A second inconclusive opinion is still not evidence that
                // either side lied, so the challenger is not slashed. It also
                // cannot hold the sole worker-facing result open forever:
                // finalize the retained base verdict/score exactly once.
                let audit_score_bps =
                    SettledAuditScores::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
                Self::finalize_audit(
                    task_id,
                    worker.clone(),
                    epoch,
                    shard_index,
                    disputed,
                    audit_score_bps,
                )?;
            }

            let _ = AuditVoteCommits::<T>::clear_prefix(challenge, T::MaxAuditVotes::get(), None);
            AuditVoteReveals::<T>::remove(challenge);
            AuditVoteCommitDeadlines::<T>::remove(challenge);
            AuditVoteDeadlines::<T>::remove(challenge);
            AuditCommittees::<T>::remove(challenge);
            AuditChallenges::<T>::remove(key);
            OpenAuditChallenges::<T>::mutate(task_id, |entries| {
                entries.retain(|entry| {
                    entry.worker != worker
                        || entry.epoch != epoch
                        || entry.shard_index != shard_index
                });
            });

            if second_verdict.is_some() || attempts_exhausted {
                // Determinate adjudication is terminal: the authoritative
                // worker result is now recorded. Exhausting bounded
                // inconclusive retries terminally applies the retained base
                // verdict instead. In either case all fraud-proof bindings
                // may be reclaimed.
                SettledAuditVotes::<T>::remove(key);
                SettledAuditScores::<T>::remove(key);
                SettledAuditCommittees::<T>::remove(key);
                AuditChallengeAttempts::<T>::remove(key);
                AuditBeacons::<T>::remove(key);
                AuditPolicySnapshots::<T>::remove(key);
            } else {
                // Infrastructure/committee unavailability proves neither side
                // right. Close only this live attempt, retain the provisional
                // base verdict and every replay binding, and give a fresh
                // challenger a complete window to retry.
                SettledAuditVotes::<T>::mutate(key, |maybe| {
                    if let Some((_, _, deadline)) = maybe {
                        *deadline = frame_system::Pallet::<T>::block_number()
                            .saturating_add(T::ChallengeWindowBlocks::get().into());
                    }
                });
                // Backfill a missing counter for a pre-upgrade live
                // challenge so every subsequent attempt is still bounded.
                AuditChallengeAttempts::<T>::insert(key, attempts);
            }

            Self::deposit_event(Event::AuditChallengeResolved {
                task_id,
                worker,
                epoch,
                shard_index,
                challenger,
                upheld,
            });
            Ok(())
        }

        #[pallet::call_index(10)]
        #[pallet::weight(<T as Config>::WeightInfo::close_audit(
            T::MaxAuditVotes::get(),
        ))]
        // Invariant: slashes and vote-state cleanup roll back atomically.
        #[frame_support::transactional]
        pub fn close_audit_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResultWithPostInfo {
            ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let deadline = AuditVoteDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= deadline,
                Error::<T>::AuditVoteOpen
            );

            let reveals = AuditVoteReveals::<T>::get(key);
            let committee = AuditCommittees::<T>::get(key)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            // Spec 55 (ADR 0092): the declared weight covers the worst case
            // (`MaxAuditVotes` members, every committed member slashed, a
            // full liability set released). Refund to what this close did.
            let mut committed = 0u32;
            let mut missed = 0u32;
            // Slash commit-but-never-reveal.
            for (voter, commitment) in AuditVoteCommits::<T>::iter_prefix(key) {
                let _ = commitment;
                committed = committed.saturating_add(1);
                if !reveals.iter().any(|(revealed, _, _)| revealed == &voter) {
                    missed = missed.saturating_add(1);
                    flchain_task_registry::Pallet::<T>::slash_verifier_bond(
                        &voter,
                        T::MissedRevealSlashBps::get(),
                    );
                }
            }

            let members = committee.len() as u32;
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let pass_votes = reveals.iter().filter(|(_, p, _)| *p).count() as u32;
            let fail_votes = reveals.len() as u32 - pass_votes;
            // spec 45: a determinate verdict claims the committee
            // re-executed the worker's reveal. With no committed
            // `AuditRevealDigests` entry there was never anything to
            // re-execute, so either sign would be fabricated — a colluding
            // committee could otherwise settle a PASS that no honest
            // challenge could ever overturn. Evidence-free verdicts
            // collapse to inconclusive (never a fabricated PASS, never a
            // fabricated FAIL).
            //
            // spec 47: the two ways to reach `None` stay apart. A MISSING
            // digest is attributable to the worker — call 19 is the
            // worker's own extrinsic, the committee/beacon/policy binding
            // it needed is already proved present by the committee check
            // above, and reaching this point proves its whole first-write
            // window (`AuditVoteCommitDeadlines` ⊂ `AuditVoteDeadlines`)
            // has closed — so the miss is priced in the `None` branch
            // below. A PRESENT digest whose votes never reach quorum is
            // the non-attributable inconclusive case: fetching and
            // re-executing the committed envelope runs over off-chain
            // storage/transport, which stays penalty-free.
            let reveal_missing = !AuditRevealDigests::<T>::contains_key(key);
            let verdict = if reveal_missing {
                None
            } else if pass_votes >= threshold {
                Some(true)
            } else if fail_votes >= threshold {
                Some(false)
            } else {
                None
            };

            let revealed = reveals.len() as u32;
            // S3.3: retain the verdict and WHO voted which way before the
            // live maps are cleared. Without this a later fraud proof could
            // show the verdict was wrong but not name anyone to slash for
            // it, which is the whole point of making the committee
            // accountable rather than merely trusted.
            if let Some(settled) = verdict {
                let voted: Vec<(T::AccountId, bool)> = reveals
                    .iter()
                    .map(|(voter, passed, _)| (voter.clone(), *passed))
                    .collect();
                if let Ok(bounded) = BoundedVec::try_from(voted) {
                    SettledAuditVotes::<T>::insert(
                        key,
                        (
                            settled,
                            bounded,
                            frame_system::Pallet::<T>::block_number()
                                .saturating_add(T::ChallengeWindowBlocks::get().into()),
                        ),
                    );
                }

                // Preserve the complete base committee, not just revealers.
                // The latter would let a withholding base member sit on the
                // nominally disjoint second opinion.
                SettledAuditCommittees::<T>::insert(key, committee.clone());
            }
            let _ = AuditVoteCommits::<T>::clear_prefix(key, T::MaxAuditVotes::get(), None);
            AuditVoteReveals::<T>::remove(key);
            AuditVoteCommitDeadlines::<T>::remove(key);
            AuditVoteDeadlines::<T>::remove(key);
            AuditCommittees::<T>::remove(key);

            match verdict {
                Some(final_passed) => {
                    let (score_sum, score_count) = reveals
                        .iter()
                        .filter(|(_, p, _)| *p == final_passed)
                        .fold((0u64, 0u64), |(sum, count), (_, _, score)| {
                            (sum + *score as u64, count + 1)
                        });
                    let audit_score_bps = (score_sum / score_count.max(1)) as u16;
                    SettledAuditScores::<T>::insert(key, audit_score_bps);
                    Self::deposit_event(Event::AuditVerdictSettled {
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        passed: final_passed,
                        audit_score_bps,
                    });
                    Ok(Some(<T as Config>::WeightInfo::close_audit_settled(
                        committee.len() as u32,
                        committed,
                        missed,
                    ))
                    .into())
                }
                None => {
                    let liable = AuditLiableVerifiers::<T>::decode_len(key).unwrap_or(0) as u32;
                    // No challengeable verdict exists. Determinate verdicts
                    // retain these two bindings until prune/adjudication so a
                    // second committee can re-execute the exact same steps
                    // under the exact same chain-owned policy.
                    AuditBeacons::<T>::remove(key);
                    AuditPolicySnapshots::<T>::remove(key);
                    AuditRevealDigests::<T>::remove(key);
                    InconclusiveAudits::<T>::mutate(|count| *count = count.saturating_add(1));
                    InconclusiveAuditKeys::<T>::insert(key, ());
                    // An inconclusive audit is terminal, not retryable: the
                    // deadline and committee are already gone and no path
                    // re-draws them. Leaving the request in `PendingAudits`
                    // would permanently consume one of the task's bounded
                    // audit slots until later audits start being dropped.
                    T::CommitmentObserver::on_audit_inconclusive(task_id, epoch, &worker);
                    Self::settle_commitment_collateral(key, reveal_missing);
                    if reveal_missing {
                        // Absence of a digest is attributable non-performance,
                        // not evidence of fraudulent training. Price it through
                        // the same offence counter as a failed audit so silence
                        // cannot buy a cheaper sanction.
                        let misses = MissedAuditReveals::<T>::mutate(&worker, |count| {
                            *count = count.saturating_add(1);
                            *count
                        });
                        flchain_task_registry::Pallet::<T>::note_worker_audit(&worker, false);
                        if !T::CommitmentObserver::on_audit_reveal_missed(epoch, &worker) {
                            flchain_task_registry::Pallet::<T>::slash_worker_bond(
                                &worker,
                                T::MissedAuditRevealSlashBps::get(),
                            );
                        }
                        Self::deposit_event(Event::AuditRevealMissed {
                            task_id,
                            worker: worker.clone(),
                            epoch,
                            shard_index,
                            misses,
                        });
                    }
                    Self::remove_pending_audit(task_id, &worker, epoch, shard_index)?;
                    Self::deposit_event(Event::AuditInconclusive {
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        revealed,
                    });
                    Ok(Some(<T as Config>::WeightInfo::close_audit_inconclusive(
                        committee.len() as u32,
                        committed,
                        liable,
                    ))
                    .into())
                }
            }
        }

        #[pallet::call_index(7)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_audit_results(
            T::MaxTaskAuditEntries::get()
        ))]
        pub fn prune_audit_results(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            before_epoch: u32,
        ) -> DispatchResult {
            Self::ensure_root_or_retention_elapsed(origin, task_id, before_epoch)?;
            let removed = AuditResults::<T>::mutate(task_id, |entries| {
                let before = entries.len();
                entries.retain(|result| result.epoch >= before_epoch);
                (before - entries.len()) as u32
            });
            Self::deposit_event(Event::AuditResultsPruned {
                task_id,
                before_epoch,
                removed,
            });
            Ok(())
        }

        /// FL-002: register a calibrated PoTT audit-execution policy. Root.
        ///
        /// The returned id is not available from the extrinsic itself; it is
        /// ``AuditPolicyCount - 1`` after the event is observed.
        #[pallet::call_index(13)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn set_audit_execution_policy(
            origin: OriginFor<T>,
            policy: AuditExecutionPolicyData,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::validate_audit_policy(&policy)?;
            let policy_id = AuditPolicyCount::<T>::get();
            let next_policy_id = policy_id
                .checked_add(1)
                .ok_or(Error::<T>::TooManyAuditPolicies)?;
            AuditPolicies::<T>::insert(policy_id, policy);
            AuditPolicyCount::<T>::put(next_policy_id);
            Self::deposit_event(Event::AuditPolicyStored { policy_id });
            Ok(())
        }

        /// FL-002: pin a Pending task to one audit-execution policy. Root or
        /// task creator. Once the task is Assigned this extrinsic fails with
        /// `TaskAuditPolicyLocked`, so the policy that will govern an audit
        /// cannot be swapped after work starts.
        #[pallet::call_index(14)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn assign_task_audit_policy(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            policy_id: u32,
        ) -> DispatchResult {
            ensure!(
                AuditPolicies::<T>::contains_key(policy_id),
                Error::<T>::AuditPolicyNotFound
            );
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Pending,
                Error::<T>::TaskAuditPolicyLocked
            );
            Self::ensure_root_or_task_creator(origin, task_id)?;
            TaskAuditPolicies::<T>::insert(task_id, policy_id);
            Self::deposit_event(Event::TaskAuditPolicyAssigned { task_id, policy_id });
            Ok(())
        }

        /// Finalize and delete one provisional base verdict after its
        /// challenge window.
        ///
        /// `SettledAuditVotes` cannot be removed inside `close_audit_vote`:
        /// those votes are the evidence a fraud challenge needs. Leaving every
        /// unchallenged verdict forever, however, makes an otherwise bounded
        /// audit pipeline grow chain state without limit. This permissionless
        /// crank closes that lifecycle once no new challenge can be opened.
        #[pallet::call_index(15)]
        #[pallet::weight(<T as Config>::WeightInfo::finalize_settled_audit())]
        #[frame_support::transactional]
        pub fn prune_settled_audit_votes(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let (settled, _, challenge_deadline) =
                SettledAuditVotes::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= challenge_deadline,
                Error::<T>::AuditVoteOpen
            );
            ensure!(
                !AuditChallenges::<T>::contains_key(key),
                Error::<T>::ChallengeAlreadyOpen
            );
            let audit_score_bps =
                SettledAuditScores::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            // This is the sole no-challenge finalization point. The base vote
            // deliberately left PendingAudits intact and never notified
            // Rewards, so applying it here cannot duplicate or reverse an
            // irreversible worker penalty.
            Self::finalize_audit(
                task_id,
                worker,
                epoch,
                shard_index,
                settled,
                audit_score_bps,
            )?;
            SettledAuditVotes::<T>::remove(key);
            SettledAuditScores::<T>::remove(key);
            SettledAuditCommittees::<T>::remove(key);
            AuditChallengeAttempts::<T>::remove(key);
            AuditBeacons::<T>::remove(key);
            AuditPolicySnapshots::<T>::remove(key);
            Ok(())
        }

        /// Commit a verdict for an open second-opinion challenge committee.
        ///
        /// This is intentionally a distinct call from `commit_audit_vote`:
        /// the original call always derives the base audit key. Challenge
        /// votes live under `challenge_key(base)` so they can never be
        /// counted in the already-settled original verdict.
        #[pallet::call_index(16)]
        #[pallet::weight(<T as Config>::WeightInfo::commit_audit_challenge_vote())]
        pub fn commit_audit_challenge_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            commitment: [u8; 32],
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            ensure!(
                AuditChallenges::<T>::contains_key(key),
                Error::<T>::AuditNotFound
            );
            let policy_id =
                AuditPolicySnapshots::<T>::get(key).ok_or(Error::<T>::AuditPolicyNotFound)?;
            let challenge = super::challenge_key(&key);
            let committee = AuditCommittees::<T>::get(challenge)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            ensure!(committee.contains(&voter), Error::<T>::NotCommitteeMember);
            ensure!(
                !AuditVoteCommits::<T>::contains_key(challenge, &voter),
                Error::<T>::DuplicateAuditVote
            );
            let deadline =
                AuditVoteCommitDeadlines::<T>::get(challenge).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() < deadline,
                Error::<T>::AuditVoteClosed
            );
            // Read the snapshot before inserting so a corrupted/retired
            // challenge cannot create an un-revealable commitment.
            let _ = policy_id;
            AuditVoteCommits::<T>::insert(challenge, &voter, commitment);
            Self::deposit_event(Event::AuditVoteCommitted {
                task_id,
                worker,
                epoch,
                shard_index,
                voter,
            });
            Ok(())
        }

        /// Reveal a previously committed challenge-committee verdict.
        #[pallet::call_index(17)]
        #[pallet::weight(<T as Config>::WeightInfo::reveal_audit_challenge_vote())]
        pub fn reveal_audit_challenge_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
            evidence_hash: Option<[u8; 32]>,
            nonce: [u8; 32],
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            ensure!(
                AuditChallenges::<T>::contains_key(key),
                Error::<T>::AuditNotFound
            );
            let policy_id =
                AuditPolicySnapshots::<T>::get(key).ok_or(Error::<T>::AuditPolicyNotFound)?;
            let challenge = super::challenge_key(&key);
            let committee = AuditCommittees::<T>::get(challenge)
                .filter(|members| !members.is_empty())
                .ok_or(Error::<T>::AuditNotFound)?;
            let commit_deadline =
                AuditVoteCommitDeadlines::<T>::get(challenge).ok_or(Error::<T>::AuditNotFound)?;
            let reveal_deadline =
                AuditVoteDeadlines::<T>::get(challenge).ok_or(Error::<T>::AuditNotFound)?;
            let now = frame_system::Pallet::<T>::block_number();
            ensure!(now >= commit_deadline, Error::<T>::AuditRevealPhaseNotOpen);
            ensure!(now < reveal_deadline, Error::<T>::AuditVoteClosed);
            ensure!(committee.contains(&voter), Error::<T>::NotCommitteeMember);
            let committed = AuditVoteCommits::<T>::get(challenge, &voter)
                .ok_or(Error::<T>::AuditVoteNotCommitted)?;
            let expected = super::audit_vote_commitment(
                &voter,
                &challenge,
                policy_id,
                passed,
                audit_score_bps,
                &evidence_hash,
                &nonce,
            );
            ensure!(committed == expected, Error::<T>::AuditVoteMismatch);
            AuditVoteReveals::<T>::try_mutate(challenge, |reveals| -> DispatchResult {
                ensure!(
                    !reveals.iter().any(|(existing, _, _)| existing == &voter),
                    Error::<T>::DuplicateAuditVote
                );
                reveals
                    .try_push((voter.clone(), passed, audit_score_bps))
                    .map_err(|_| Error::<T>::TooManyAuditVotes)?;
                Ok(())
            })?;
            Self::deposit_event(Event::AuditVoteCast {
                task_id,
                worker,
                epoch,
                shard_index,
                voter,
                passed,
            });
            Ok(())
        }

        /// Retry committee sampling for a scheduled audit that could not draw
        /// a committee when its delayed beacon first resolved.
        ///
        /// Verifier availability is infrastructure state, not evidence of
        /// worker fault. A failed retry therefore leaves the audit pending and
        /// emits the normal `AuditCommitteeUnavailable` coverage signal; any
        /// signed account may retry after the pool recovers. The call is only
        /// valid before a committee or either vote deadline exists, so it can
        /// never re-roll an already opened committee.
        #[pallet::call_index(18)]
        #[pallet::weight(<T as Config>::WeightInfo::retry_audit_committee(
            <T as flchain_task_registry::Config>::MaxVerifiers::get(),
        ))]
        #[frame_support::transactional]
        pub fn retry_audit_committee(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let pending = PendingAudits::<T>::get(task_id)
                .into_iter()
                .find(|entry| {
                    entry.worker == worker
                        && entry.epoch == epoch
                        && entry.shard_index == shard_index
                })
                .ok_or(Error::<T>::AuditNotFound)?;

            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            ensure!(
                !AuditCommittees::<T>::contains_key(key)
                    && !AuditVoteCommitDeadlines::<T>::contains_key(key)
                    && !AuditVoteDeadlines::<T>::contains_key(key)
                    // A determinate base verdict deliberately keeps the
                    // request pending during its challenge window while the
                    // live committee/deadlines are cleared. Treating that as
                    // a failed initial draw would reopen the base lifecycle
                    // and could apply two worker-facing outcomes.
                    && !SettledAuditVotes::<T>::contains_key(key)
                    && !AuditChallenges::<T>::contains_key(key),
                Error::<T>::AuditVoteOpen
            );
            // Bound infrastructure-only waiting by one entropy + vote +
            // challenge horizon from the original request. Retrying cannot
            // move this deadline. Never treat absent verifiers as worker fault.
            let timeout = pending
                .requested_at
                .saturating_add(T::AuditEntropyDelayBlocks::get().max(1) as u64)
                .saturating_add(T::AuditVoteDeadlineBlocks::get().max(1) as u64)
                .saturating_add(T::ChallengeWindowBlocks::get() as u64);
            let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            if now >= timeout {
                AuditBeacons::<T>::remove(key);
                AuditPolicySnapshots::<T>::remove(key);
                AuditRevealDigests::<T>::remove(key);
                InconclusiveAudits::<T>::mutate(|count| *count = count.saturating_add(1));
                InconclusiveAuditKeys::<T>::insert(key, ());
                T::CommitmentObserver::on_audit_inconclusive(task_id, epoch, &worker);
                Self::settle_commitment_collateral(key, false);
                Self::remove_pending_audit(task_id, &worker, epoch, shard_index)?;
                Self::deposit_event(Event::AuditInconclusive {
                    task_id,
                    worker,
                    epoch,
                    shard_index,
                    revealed: 0,
                });
                return Ok(());
            }

            ensure!(
                AuditBeacons::<T>::contains_key(key),
                Error::<T>::AuditNotFound
            );
            ensure!(
                AuditPolicySnapshots::<T>::contains_key(key),
                Error::<T>::AuditPolicyNotFound
            );

            // `false` is intentionally not an extrinsic error: rolling the
            // transaction back would also erase the coverage event. Pending
            // audit state and reward escrow remain intact for a later retry.
            let _ = Self::draw_audit_committee(task_id, &worker, epoch, shard_index);
            Ok(())
        }

        /// Commit the digest of one exact, signed remote audit-reveal
        /// envelope.
        ///
        /// The audited worker is the only writer. The immutable replay
        /// context must already exist and a non-empty base committee must be
        /// inside its live vote window. Exact retries are idempotent so a
        /// worker can safely reconcile a finalized transaction after a
        /// crash; a different digest is rejected rather than replacing the
        /// evidence a committee may already have fetched.
        #[pallet::call_index(19)]
        #[pallet::weight(<T as Config>::WeightInfo::commit_audit_reveal())]
        pub fn commit_audit_reveal(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            reveal_digest: [u8; 32],
        ) -> DispatchResult {
            let submitter = ensure_signed(origin)?;
            ensure!(submitter == worker, Error::<T>::WorkerMismatch);
            ensure!(
                reveal_digest != [0u8; 32],
                Error::<T>::InvalidAuditRevealDigest
            );

            let pending = PendingAudits::<T>::get(task_id).iter().any(|entry| {
                entry.worker == worker && entry.epoch == epoch && entry.shard_index == shard_index
            });
            ensure!(pending, Error::<T>::AuditNotFound);

            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            if let Some(existing) = AuditRevealDigests::<T>::get(key) {
                ensure!(
                    existing == reveal_digest,
                    Error::<T>::AuditRevealDigestConflict
                );
                return Ok(());
            }

            ensure!(
                AuditBeacons::<T>::contains_key(key),
                Error::<T>::AuditNotFound
            );
            ensure!(
                AuditPolicySnapshots::<T>::contains_key(key),
                Error::<T>::AuditPolicyNotFound
            );
            let committee = AuditCommittees::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(!committee.is_empty(), Error::<T>::AuditNotFound);
            // A first publication must be available while committee members
            // can still commit their verdicts. Allowing the worker to anchor
            // bytes only in the reveal phase would make an honest verifier
            // unable to vote on them and would turn deliberate withholding
            // into a guaranteed inconclusive audit. Exact retries above stay
            // idempotent after this boundary for transaction reconciliation.
            let commit_deadline =
                AuditVoteCommitDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() < commit_deadline,
                Error::<T>::AuditVoteClosed
            );

            AuditRevealDigests::<T>::insert(key, reveal_digest);
            Self::deposit_event(Event::AuditRevealCommitted {
                task_id,
                worker,
                epoch,
                shard_index,
                reveal_digest,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn ensure_root_or_task_creator(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
        ) -> DispatchResult {
            if ensure_root(origin.clone()).is_ok() {
                return Ok(());
            }
            let who = ensure_signed(origin)?;
            let creator = flchain_task_registry::Pallet::<T>::task_creators(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(who == creator, Error::<T>::NotTaskOwner);
            Ok(())
        }

        fn audit_policy_is_valid(policy: &AuditExecutionPolicyData) -> bool {
            policy.epsilon_quantized > 0
                && policy.epsilon_scale <= 18
                && policy.min_reexecuted_steps > 0
                && u32::from(policy.min_reexecuted_steps) <= T::AuditedStepsPerRound::get()
                && policy
                    .model_runtime_fingerprint
                    .iter()
                    .any(|byte| *byte != 0)
                && policy
                    .calibration_manifest_hash
                    .iter()
                    .any(|byte| *byte != 0)
        }

        fn validate_audit_policy(policy: &AuditExecutionPolicyData) -> DispatchResult {
            ensure!(
                Self::audit_policy_is_valid(policy),
                Error::<T>::InvalidAuditPolicy
            );
            Ok(())
        }

        /// The policy id in force for `task_id`, falling back to the genesis
        /// default. ``None`` means the chain has no policy — a posture the
        /// production-spec check must reject.
        fn policy_id_for_task(task_id: flchain_task_registry::TaskId) -> Option<u32> {
            TaskAuditPolicies::<T>::get(task_id).or_else(DefaultAuditPolicy::<T>::get)
        }

        /// ADR 0050: the runtime fingerprint of the policy snapshotted for
        /// audit `key`. `None` when the snapshot or its policy is missing.
        fn audit_runtime_fingerprint(key: [u8; 32]) -> Option<[u8; 32]> {
            let policy_id = AuditPolicySnapshots::<T>::get(key)?;
            AuditPolicies::<T>::get(policy_id).map(|policy| policy.model_runtime_fingerprint)
        }

        /// Freeze the task policy for one audit exactly once. Returning
        /// `false` leaves the audit pending/inconclusive; it never invents a
        /// verifier-local fallback policy.
        fn snapshot_audit_policy(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> bool {
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            if AuditPolicySnapshots::<T>::contains_key(key) {
                return true;
            }
            let Some(policy_id) = Self::policy_id_for_task(task_id) else {
                return false;
            };
            if !AuditPolicies::<T>::contains_key(policy_id) {
                return false;
            }
            AuditPolicySnapshots::<T>::insert(key, policy_id);
            Self::deposit_event(Event::AuditPolicySnapshotted {
                task_id,
                worker: worker.clone(),
                epoch,
                shard_index,
                policy_id,
            });
            true
        }

        /// Origin gate for pruning: Root always may; any signed account may
        /// once the retention window has elapsed for `before_epoch`.
        fn ensure_root_or_retention_elapsed(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            before_epoch: u32,
        ) -> DispatchResult {
            if ensure_root(origin.clone()).is_ok() {
                return Ok(());
            }
            ensure_signed(origin)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                before_epoch
                    .checked_add(T::PruneRetentionEpochs::get())
                    .is_some_and(|deadline| deadline <= task.epoch),
                Error::<T>::RetentionNotElapsed
            );
            Ok(())
        }

        /// Whether an account can still be slashed by any unresolved audit.
        pub fn has_open_verifier_liability(who: &T::AccountId) -> bool {
            OpenVerifierLiabilities::<T>::get(who) > 0
        }

        // Stage the complete bounded union before any write. Retain original
        // voters and all challengers until the single terminal audit result.
        fn retain_verifier_liabilities(key: [u8; 32], parties: &[T::AccountId]) -> bool {
            let mut retained = AuditLiableVerifiers::<T>::get(key);
            let mut added = Vec::new();
            for party in parties {
                if !retained.contains(party) {
                    if retained.try_push(party.clone()).is_err()
                        || OpenVerifierLiabilities::<T>::get(party) == u32::MAX
                    {
                        return false;
                    }
                    added.push(party.clone());
                }
            }
            AuditLiableVerifiers::<T>::insert(key, retained);
            for party in added {
                OpenVerifierLiabilities::<T>::mutate(party, |count| *count += 1);
            }
            true
        }

        /// Release worker escrow and verifier duties only at terminal settlement.
        fn remove_pending_audit(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            PendingAudits::<T>::try_mutate(task_id, |entries| -> DispatchResult {
                let index = entries
                    .iter()
                    .position(|entry| {
                        &entry.worker == worker
                            && entry.epoch == epoch
                            && entry.shard_index == shard_index
                    })
                    .ok_or(Error::<T>::AuditNotFound)?;
                let _ = entries.remove(index);
                Ok(())
            })?;
            UnresolvedAuditsByEpochWorker::<T>::mutate_exists(epoch, worker, |maybe_count| {
                let remaining = maybe_count.unwrap_or_default().saturating_sub(1);
                *maybe_count = (remaining > 0).then_some(remaining);
            });
            Self::release_open_audit_work(worker);
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            for party in AuditLiableVerifiers::<T>::take(key) {
                OpenVerifierLiabilities::<T>::mutate_exists(party, |count| {
                    *count = count.and_then(|n| n.checked_sub(1)).filter(|n| *n > 0);
                });
            }
            Ok(())
        }

        /// Record a committee-decided audit verdict: drop the pending audit,
        /// append the result, and notify the rewards observer.
        pub(crate) fn finalize_audit(
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        ) -> DispatchResult {
            let resolved_at = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            Self::remove_pending_audit(task_id, &worker, epoch, shard_index)?;
            AuditResults::<T>::try_mutate(task_id, |entries| {
                entries
                    .try_push(AuditResultOf::<T> {
                        worker: worker.clone(),
                        task_id,
                        epoch,
                        shard_index,
                        passed,
                        audit_score_bps,
                        resolved_at,
                    })
                    .map_err(|_| Error::<T>::TooManyAuditResults)
            })?;
            T::CommitmentObserver::on_audit_resolved(task_id, epoch, &worker, passed);
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            Self::settle_commitment_collateral(key, !passed);
            AuditRevealDigests::<T>::remove(key);
            Self::deposit_event(Event::AuditResolved {
                task_id,
                worker,
                epoch,
                shard_index,
                passed,
                audit_score_bps,
            });
            Ok(())
        }

        fn map_verification_error(error: VerificationError) -> Error<T> {
            match error {
                VerificationError::ModelMismatch => Error::<T>::ModelMismatch,
                VerificationError::VerificationProfileMismatch => {
                    Error::<T>::VerificationProfileMismatch
                }
                VerificationError::SketchMetadataMissing => Error::<T>::SketchMetadataMissing,
                VerificationError::SketchMetadataInvalid => Error::<T>::SketchMetadataInvalid,
                VerificationError::ParamsIdMismatch => Error::<T>::ParamsIdMismatch,
                VerificationError::DpPolicyInvalid => Error::<T>::DpPolicyInvalid,
                VerificationError::VectorMetaInvalid => Error::<T>::VectorMetaInvalid,
                VerificationError::TranscriptMetaInvalid => Error::<T>::TranscriptMetaInvalid,
                VerificationError::TranscriptMetaMissing => Error::<T>::TranscriptMetaMissing,
                VerificationError::EpochMismatch => Error::<T>::EpochMismatch,
                VerificationError::InsufficientSteps => Error::<T>::InsufficientSteps,
                VerificationError::ExcessiveSteps => Error::<T>::ExcessiveSteps,
                VerificationError::UnknownShard => Error::<T>::UnknownShard,
                VerificationError::DpAttestationInvalid => Error::<T>::DpAttestationInvalid,
                VerificationError::DpSigmaTooLow => Error::<T>::DpSigmaTooLow,
                VerificationError::DpSigmaTooHigh => Error::<T>::DpSigmaTooHigh,
                VerificationError::InvalidNumSamples => Error::<T>::InvalidNumSamples,
                VerificationError::NumSamplesExceedsStepBudget => {
                    Error::<T>::NumSamplesExceedsStepBudget
                }
                VerificationError::WorkerNotRegistered => Error::<T>::WorkerRecordMissing,
                VerificationError::StatisticalAnomaly => Error::<T>::StatisticalAnomaly,
                VerificationError::VrfKeyMissing => Error::<T>::VrfKeyMissing,
                VerificationError::VrfProofInvalid => Error::<T>::VrfProofInvalid,
            }
        }

        /// V2 commitment bindings for `(task, epoch)` (M3): one entry per
        /// verified `V2Sketch` commitment —
        /// `(worker, shard_index, update_root, Some(vector_len) if V2.1,
        /// payload_root if protocol-v4 metadata committed one,
        /// masked_payload_hash)`.
        /// Consumed by the aggregation pallet's opening verification through
        /// the runtime-wired `V2CommitmentProvider` adapter.
        pub fn v2_commitment_bindings(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        ) -> Vec<(
            T::AccountId,
            u16,
            [u8; 32],
            Option<u32>,
            Option<[u8; 32]>,
            [u8; 32],
        )> {
            Self::commitments_at(task_id, epoch)
                .iter()
                .filter(|commitment| {
                    commitment.epoch == epoch
                        && commitment.verification_profile
                            == flchain_task_registry::VerificationProfile::V2Sketch
                })
                .map(|commitment| {
                    (
                        commitment.worker.clone(),
                        commitment.shard_index,
                        commitment.update_root,
                        commitment.vector_meta.map(|meta| meta.vector_len),
                        commitment.vector_meta.and_then(|meta| meta.payload_root),
                        commitment.masked_payload_hash,
                    )
                })
                .collect()
        }

        /// Unique shards with a verified V2 commitment in `(task, epoch)`.
        ///
        /// New submissions and pruning keep the compact storage index
        /// authoritative, so completion and reward guards avoid decoding
        /// proof-bearing commitment records. A missing key can only mean
        /// zero commitments or pre-index state; derive from the source vector
        /// in that case so an upgrade never fails open. Pruning writes an
        /// explicit empty key once the final indexed commitment is removed.
        pub fn v2_commitment_shards(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        ) -> Vec<u16> {
            if VerifiedV2CommitmentShards::<T>::contains_key(task_id, epoch) {
                return VerifiedV2CommitmentShards::<T>::get(task_id, epoch).into_inner();
            }

            let mut shards = Vec::new();
            for commitment in Self::commitments_at(task_id, epoch)
                .iter()
                .filter(|commitment| {
                    commitment.epoch == epoch
                        && commitment.verification_profile
                            == flchain_task_registry::VerificationProfile::V2Sketch
                })
            {
                if !shards.contains(&commitment.shard_index) {
                    shards.push(commitment.shard_index);
                }
            }
            shards
        }

        fn epoch_round_time_ms(task_id: flchain_task_registry::TaskId, epoch: u32) -> Option<u64> {
            let (min_block, max_block) = EpochSubmissionRange::<T>::get(task_id, epoch)?;
            let span_blocks = max_block.saturating_sub(min_block).saturating_add(1);
            let observed = span_blocks.saturating_mul(T::BlockTimeMs::get());
            let target = T::TargetRoundTimeMs::get();
            if target == 0 {
                return Some(observed);
            }
            // Invariant: clamp the first-to-last submission span to the target
            // order of magnitude so difficulty tracks round time, not window width.
            let min_actual = (target / 2).max(1);
            let max_actual = target.saturating_mul(2).max(1);
            Some(observed.clamp(min_actual, max_actual))
        }

        /// Derive 32 bytes of audit-resolution entropy by folding several recent
        /// block hashes (parent and two earlier blocks) together. Mixing hashes
        /// authored by different delegates makes it materially harder for a
        /// single colluding block author to grind the audit outcome than the
        /// previous single-parent-hash source. This is not perfectly unbiasable:
        /// a majority of consecutive colluding authors can still bias it (see the
        /// residual-trust note in docs/CONSENSUS.md).
        fn audit_entropy() -> [u8; 32] {
            let current = frame_system::Pallet::<T>::block_number();
            let mut preimage: Vec<u8> = Vec::new();
            let mut height = current;
            for _ in 0..3u32 {
                height = height.saturating_sub(One::one());
                let hash = frame_system::Pallet::<T>::block_hash(height);
                // LOW-8: `block_hash(n)` returns the default (all-zero) hash for
                // heights that were never authored (very early blocks) or have
                // been pruned past `BlockHashCount`. Folding zero bytes would
                // hand an attacker a predictable, grindable contribution, so
                // drop them. If every sampled height is zero the preimage
                // degenerates to the domain separator + empty list — weak but
                // deterministic — and is only reachable in the first blocks of
                // a chain, where the delayed-beacon audit path still supplies
                // post-submission entropy.
                if hash.as_ref().iter().any(|byte| *byte != 0) {
                    preimage.extend_from_slice(hash.as_ref());
                }
            }
            (b"FLCHAIN-AUDIT-ENTROPY-V1".as_slice(), preimage)
                .encode()
                .using_encoded(sp_io::hashing::blake2_256)
        }

        /// Refuse a commitment whose `(worker, task, epoch, shard)` was
        /// already accepted.
        fn ensure_not_submitted(commitment: &GradientCommitmentOf<T>) -> DispatchResult {
            ensure!(
                !SubmittedCommitments::<T>::get((
                    &commitment.worker,
                    commitment.task_id,
                    commitment.epoch,
                    commitment.shard_index
                )),
                Error::<T>::DuplicateCommitment
            );
            Ok(())
        }

        /// The per-transaction part of admission: the task, its status and
        /// assignments, and the chain parameters every commitment of this
        /// transaction is checked against.
        fn submission_scope(
            task_id: flchain_task_registry::TaskId,
        ) -> Result<SubmissionScope<T>, DispatchError> {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssigned
            );
            ensure!(
                flchain_task_registry::Pallet::<T>::task_accepts_new_work(task_id),
                Error::<T>::TaskCompletionPending
            );
            let assignments = flchain_task_registry::Pallet::<T>::assignments_for(task_id);
            let submission_block =
                frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            let parent_hash = frame_system::Pallet::<T>::parent_hash();
            Ok(SubmissionScope {
                task_id,
                task,
                assignments,
                dp_budget_limit: DpBudgetLimit::<T>::get(),
                require_transcript: RequireTranscript::<T>::get(),
                require_payload_root: RequirePayloadRoot::<T>::get(),
                min_train_steps: CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get()),
                submission_block,
                submission_context_hash: audit_submission_context_hash(
                    parent_hash.as_ref(),
                    submission_block,
                ),
            })
        }

        /// Every per-commitment admission check, then the commitment's audit
        /// collateral and its delayed audit selection (drawn later from
        /// `selection_pre_output` and entropy pinned after inclusion).
        /// `proof` says whether the VRF proof is checked here (single path)
        /// or the caller already verified the worker's leaf signature.
        fn admit_commitment(
            scope: &SubmissionScope<T>,
            commitment: &GradientCommitmentOf<T>,
            proof: AdmissionProof,
            selection_pre_output: [u8; 32],
        ) -> Result<Admitted, DispatchError> {
            let who = &commitment.worker;
            ensure!(
                commitment.task_id == scope.task_id,
                Error::<T>::TaskNotFound
            );
            Self::ensure_not_submitted(commitment)?;
            let assigned = scope.assignments.iter().any(|assignment| {
                &assignment.worker_id == who && assignment.shard_index == commitment.shard_index
            });
            ensure!(assigned, Error::<T>::WorkerNotAssigned);
            ensure!(
                flchain_task_registry::Pallet::<T>::assignments_have_required_cohort(
                    &scope.assignments,
                    commitment.shard_index,
                ),
                Error::<T>::InsufficientShardCohort
            );
            // Assignment membership alone is not enough: task assignments are
            // computed once and persist for the task's lifetime, while
            // `deregister_worker` (+ `claim_unbonded_worker` after the
            // unbonding delay) releases the bond without touching them. A
            // deregistered account would otherwise keep submitting — and keep
            // earning — with ZERO stake at risk, which is exactly the
            // slash-evasion A2 set out to close. Require a live registration.
            ensure!(
                flchain_task_registry::WorkerCapabilities::<T>::contains_key(who),
                Error::<T>::WorkerNotRegistered
            );
            ensure!(
                flchain_task_registry::Pallet::<T>::worker_bond_is_sufficient(who),
                Error::<T>::WorkerBondInsufficient
            );
            // A production-style chain enables the on-chain DP budget.  Such
            // submissions must use the spec-16 policy-bound attestation; if
            // `None` remained accepted, a worker could omit sample rate, clip
            // norm and accountant identity while still consuming budget under
            // a claimed sigma. Dev/local chains keep the zero-budget legacy
            // compatibility path.
            if scope.dp_budget_limit > 0 {
                ensure!(commitment.dp_policy.is_some(), Error::<T>::DpPolicyInvalid);
            }

            // FL-007: `num_samples` is self-reported. Bound it by the only
            // independent chain fact available at submission time: the worker's
            // committed dataset size (`n_records`) for the submitted epoch.
            // A production chain with `RequireTranscript` additionally refuses
            // contributions with no dataset commitment at all — they would be
            // unauditable and "unknown" must not become "paid".
            let dataset_records = flchain_task_registry::Pallet::<T>::dataset_commitment_at(
                commitment.task_id,
                who,
                commitment.epoch,
            );
            if scope.require_transcript {
                ensure!(
                    Self::policy_id_for_task(commitment.task_id).is_some(),
                    Error::<T>::AuditPolicyNotFound
                );
                ensure!(
                    dataset_records.is_some(),
                    Error::<T>::DatasetCommitmentMissing
                );
            }
            if let Some((_data_root, n_records)) = dataset_records {
                ensure!(
                    commitment.num_samples <= n_records,
                    Error::<T>::NumSamplesExceedsDatasetCommitment
                );
            }

            let context = VerificationContext {
                min_train_steps: scope.min_train_steps,
                max_train_steps: <T as Config>::MaxTrainSteps::get(),
                audit_probability: T::AuditProbability::get(),
                max_norm_deviation_multiplier: T::MaxNormDeviationMultiplier::get(),
                min_dp_sigma_quantized: T::MinDpSigmaQuantized::get(),
                max_dp_sigma_quantized: T::MaxDpSigmaQuantized::get(),
                max_samples_per_round: T::MaxSamplesPerRound::get(),
                max_batch_size_per_step: T::MaxBatchSizePerStep::get(),
                max_vector_len: T::MaxVectorLen::get(),
                block_hash: scope.submission_context_hash,
                worker_record: WorkerRecords::<T>::get(who),
                task_id: commitment.task_id,
                require_transcript: scope.require_transcript,
                require_payload_root: scope.require_payload_root,
            };
            let should_audit = match proof {
                AdmissionProof::Vrf => {
                    verify_commitment(commitment, &scope.task, &context)
                        .map_err(Self::map_verification_error)?
                        .should_audit
                }
                AdmissionProof::LeafSignature => {
                    verify_commitment_fields(commitment, &scope.task, &context)
                        .map_err(Self::map_verification_error)?;
                    false
                }
            };

            // M7: conservative on-chain declared-policy budget per
            // (worker, task). The projection ignores subsampling amplification,
            // so it upper-bounds a matching executed Gaussian mechanism for any
            // declared sample rate. It does not prove that mechanism executed;
            // the Python accountant maintains a local RDP projection.
            let mut dp_charge: Option<(u64, u64)> = None;
            if scope.dp_budget_limit > 0 {
                let round_epsilon_milli = crate::dp_budget::round_epsilon_milli(
                    commitment.dp_sigma_quantized,
                    commitment.num_steps,
                );
                // Invariant: reject the u64::MAX sentinel so an unbounded
                // declared-policy charge cannot pass the budget comparison.
                ensure!(
                    round_epsilon_milli != u64::MAX,
                    Error::<T>::DpBudgetExhausted
                );
                let spent = DpBudgetSpentMilli::<T>::get(who, commitment.task_id);
                let new_spent = spent.saturating_add(round_epsilon_milli);
                ensure!(
                    new_spent <= scope.dp_budget_limit,
                    Error::<T>::DpBudgetExhausted
                );
                dp_charge = Some((round_epsilon_milli, new_spent));
            }

            // The public norm is untrusted telemetry: its proofs establish
            // range and commitment consistency, not derivation from training.
            // Neither it nor the legacy worker-norm fields feed admission or
            // audit selection in spec 39. Delayed VRF selection is resolved
            // after submission, so this immediate outcome remains false.
            if should_audit {
                Self::schedule_audit(
                    commitment.task_id,
                    who,
                    commitment.epoch,
                    commitment.shard_index,
                    0,
                    scope.submission_block,
                );
            }

            Self::lock_commitment_collateral(
                commitment.task_id,
                who,
                commitment.epoch,
                commitment.shard_index,
            )?;

            let delay = T::AuditEntropyDelayBlocks::get().max(1) as u64;
            let resolve_at = scope.submission_block.saturating_add(delay);
            Self::queue_audit_selection(
                resolve_at,
                AuditSelectionOf::<T> {
                    worker: who.clone(),
                    task_id: commitment.task_id,
                    epoch: commitment.epoch,
                    shard_index: commitment.shard_index,
                    vrf_pre_output: selection_pre_output,
                    submitted_at: scope.submission_block,
                    // Carried forward so beacon resolution can pin the
                    // audited steps without re-scanning the task's
                    // commitment vector. 0 = no PoTT binding.
                    num_leaves: commitment
                        .transcript_meta
                        .map(|meta| meta.num_leaves)
                        .unwrap_or(0),
                },
            )?;
            Ok(Admitted {
                dp_charge,
                should_audit,
            })
        }

        /// A scoped read touches at most one archived page or the hot
        /// vector. The epoch filter also handles drained legacy state.
        pub fn commitments_at(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        ) -> Vec<GradientCommitmentOf<T>> {
            let mut entries = ArchivedCommitmentPages::<T>::get(task_id, epoch)
                .unwrap_or_else(|| VerifiedCommitments::<T>::get(task_id));
            entries.retain(|entry| entry.epoch == epoch);
            entries.into_inner()
        }

        fn rotate_commitment_page(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            entries: &mut BoundedVec<GradientCommitmentOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ) -> Result<(), Error<T>> {
            let Some(previous) = entries.first().map(|entry| entry.epoch) else {
                return Ok(());
            };
            ensure!(
                previous <= epoch && entries.iter().all(|entry| entry.epoch == previous),
                Error::<T>::CommitmentHistoryInconsistent
            );
            if previous == epoch {
                return Ok(());
            }
            let mut epochs = ArchivedCommitmentEpochs::<T>::get(task_id);
            ensure!(
                !epochs.contains(&previous)
                    && !ArchivedCommitmentPages::<T>::contains_key(task_id, previous),
                Error::<T>::CommitmentHistoryInconsistent
            );
            epochs
                .try_push(previous)
                .map_err(|_| Error::<T>::CommitmentHistoryFull)?;
            ArchivedCommitmentPages::<T>::insert(task_id, previous, core::mem::take(entries));
            ArchivedCommitmentEpochs::<T>::insert(task_id, epochs);
            Ok(())
        }

        /// Append admitted commitments of one epoch to the task's verified
        /// vector (once per transaction), refresh the V2 shard index and the
        /// epoch's submission range.
        fn store_verified_commitments(
            scope: &SubmissionScope<T>,
            epoch: u32,
            commitments: Vec<GradientCommitmentOf<T>>,
        ) -> DispatchResult {
            let is_v2 = scope.task.verification_profile
                == flchain_task_registry::VerificationProfile::V2Sketch;
            let submission_block = scope.submission_block;
            let indexed_v2_shards: Option<BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask>> =
                VerifiedCommitments::<T>::try_mutate(
                    scope.task_id,
                    |entries| -> Result<
                        Option<BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask>>,
                        Error<T>,
                    > {
                        Self::rotate_commitment_page(scope.task_id, epoch, entries)?;
                        for mut verified_commitment in commitments {
                            verified_commitment.submitted_at = submission_block;
                            entries
                                .try_push(verified_commitment)
                                .map_err(|_| Error::<T>::TooManyVerifiedCommitments)?;
                        }
                        if !is_v2 {
                            return Ok(None);
                        }

                        // Rebuild from the authoritative vector rather than merely
                        // appending this shard. That lazily incorporates any
                        // pre-index commitments from the same epoch during an
                        // upgrade without ever treating a partial index as complete.
                        let mut shards: BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask> =
                            Default::default();
                        for entry in entries.iter().filter(|entry| {
                            entry.epoch == epoch
                                && entry.verification_profile
                                    == flchain_task_registry::VerificationProfile::V2Sketch
                        }) {
                            if !shards.contains(&entry.shard_index) {
                                shards
                                    .try_push(entry.shard_index)
                                    .map_err(|_| Error::<T>::TooManyVerifiedCommitments)?;
                            }
                        }
                        Ok(Some(shards))
                    },
                )?;
            if let Some(shards) = indexed_v2_shards {
                VerifiedV2CommitmentShards::<T>::insert(scope.task_id, epoch, shards);
            }
            EpochSubmissionRange::<T>::mutate(scope.task_id, epoch, |range| {
                let (min_b, max_b) = range.unwrap_or((submission_block, submission_block));
                *range = Some((min_b.min(submission_block), max_b.max(submission_block)));
            });
            Ok(())
        }

        /// The per-commitment facts after admission: the dedup flag, the DP
        /// charge, the reward-side contribution and the events.
        fn record_commitment(
            scope: &SubmissionScope<T>,
            commitment: &GradientCommitmentOf<T>,
            admitted: Admitted,
        ) {
            let who = &commitment.worker;
            SubmittedCommitments::<T>::insert(
                (
                    who,
                    commitment.task_id,
                    commitment.epoch,
                    commitment.shard_index,
                ),
                true,
            );

            if let Some((round_epsilon_milli, total_spent_milli)) = admitted.dp_charge {
                DpBudgetSpentMilli::<T>::insert(who, commitment.task_id, total_spent_milli);
                Self::deposit_event(Event::DpBudgetCharged {
                    task_id: commitment.task_id,
                    worker: who.clone(),
                    round_epsilon_milli,
                    total_spent_milli,
                });
            }

            // Derive the reward-side contribution directly from this verified
            // on-chain fact. Uniqueness per (worker, task, epoch, shard) is
            // guaranteed by the SubmittedCommitments dedup above.
            T::CommitmentObserver::on_verified_commitment(
                commitment.task_id,
                commitment.epoch,
                who,
                commitment.shard_index,
                commitment.num_samples,
                commitment.num_steps,
                matches!(
                    scope.task.verification_profile,
                    flchain_task_registry::VerificationProfile::V2Sketch
                ),
            );

            Self::deposit_event(Event::CommitmentVerified {
                task_id: commitment.task_id,
                worker: who.clone(),
                // Delayed VRF selection is reported when it resolves; spec 39
                // has no immediate norm-derived audit override.
                should_audit: admitted.should_audit,
                audit_score_parts: 0,
            });
        }

        pub(crate) fn lock_commitment_collateral(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            use frame_support::traits::NamedReservableCurrency;
            let amount = flchain_task_registry::Pallet::<T>::commitment_collateral(task_id)
                .ok_or(Error::<T>::InsufficientCommitmentCollateral)?;
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            <T as flchain_task_registry::Config>::Currency::reserve_named(
                &flchain_task_registry::COMMITMENT_COLLATERAL_ID,
                worker,
                amount,
            )
            .map_err(|_| Error::<T>::InsufficientCommitmentCollateral)?;
            CommitmentCollaterals::<T>::insert(key, (worker.clone(), amount));
            Self::deposit_event(Event::CommitmentCollateralLocked {
                worker: worker.clone(),
                key,
                amount,
            });
            Ok(())
        }

        /// Release or forfeit the collateral of the commitment behind `key`;
        /// a no-op once it has already been settled.
        pub(crate) fn settle_commitment_collateral(key: [u8; 32], forfeit: bool) {
            use frame_support::traits::NamedReservableCurrency;
            let Some((worker, amount)) = CommitmentCollaterals::<T>::take(key) else {
                return;
            };
            let id = &flchain_task_registry::COMMITMENT_COLLATERAL_ID;
            if forfeit {
                let _ = <T as flchain_task_registry::Config>::Currency::slash_reserved_named(
                    id, &worker, amount,
                );
                Self::deposit_event(Event::CommitmentCollateralForfeited {
                    worker,
                    key,
                    amount,
                });
            } else {
                let _ = <T as flchain_task_registry::Config>::Currency::unreserve_named(
                    id, &worker, amount,
                );
                Self::deposit_event(Event::CommitmentCollateralReleased {
                    worker,
                    key,
                    amount,
                });
            }
        }

        /// Queue one delayed audit decision and escrow this worker's epoch
        /// contribution until the entropy-dependent selection resolves.
        pub(crate) fn queue_audit_selection(
            resolve_at: u64,
            selection: AuditSelectionOf<T>,
        ) -> DispatchResult {
            let task_id = selection.task_id;
            let epoch = selection.epoch;
            let worker = selection.worker.clone();
            let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            // Every caller queues strictly in the future, so an entry can
            // never land behind the drain cursor (which is at most `now + 1`).
            debug_assert!(
                resolve_at > now,
                "audit selections resolve in a later block"
            );
            if let Some((oldest, _)) = AuditSelectionCursor::<T>::get() {
                ensure!(
                    now.saturating_sub(oldest) <= u64::from(T::MaxAuditSelectionLagBlocks::get()),
                    Error::<T>::AuditQueueCongested
                );
            }
            let index = AuditSelectionQueueLen::<T>::get(resolve_at);
            let next = index
                .checked_add(1)
                .ok_or(Error::<T>::TooManyPendingAudits)?;
            AuditSelectionQueue::<T>::insert(resolve_at, index, selection);
            AuditSelectionQueueLen::<T>::insert(resolve_at, next);
            PendingSelectionsByTask::<T>::mutate(task_id, |count| {
                *count = count.saturating_add(1);
            });
            PendingSelectionsByEpochWorker::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
            });
            Self::note_open_audit_work(&worker);
            Ok(())
        }

        fn finish_audit_selection(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            worker: &T::AccountId,
        ) {
            PendingSelectionsByTask::<T>::mutate_exists(task_id, |maybe_count| {
                let count = maybe_count.unwrap_or_default();
                debug_assert!(count > 0, "resolved task selection must have been queued");
                let remaining = count.saturating_sub(1);
                *maybe_count = (remaining > 0).then_some(remaining);
            });
            PendingSelectionsByEpochWorker::<T>::mutate_exists(epoch, worker, |maybe_count| {
                let count = maybe_count.unwrap_or_default();
                debug_assert!(count > 0, "resolved worker selection must have been queued");
                let remaining = count.saturating_sub(1);
                *maybe_count = (remaining > 0).then_some(remaining);
            });
            Self::release_open_audit_work(worker);
        }

        fn note_open_audit_work(worker: &T::AccountId) {
            OpenAuditWorkByWorker::<T>::mutate(worker, |count| {
                *count = count.saturating_add(1);
            });
        }

        fn release_open_audit_work(worker: &T::AccountId) {
            OpenAuditWorkByWorker::<T>::mutate_exists(worker, |maybe_count| {
                let remaining = maybe_count.unwrap_or_default().saturating_sub(1);
                *maybe_count = (remaining > 0).then_some(remaining);
            });
        }

        /// O(1) worker-unbond gate: any delayed selection or scheduled /
        /// provisional / challenged audit in any epoch.
        pub fn has_open_audit_work(worker: &T::AccountId) -> bool {
            OpenAuditWorkByWorker::<T>::get(worker) > 0
        }

        /// O(1) reward-settlement gate. Both an unresolved delayed draw and a
        /// scheduled/provisional audit keep the worker's epoch contribution in
        /// escrow.
        pub fn has_unresolved_audit_work(epoch: u32, worker: &T::AccountId) -> bool {
            PendingSelectionsByEpochWorker::<T>::get(epoch, worker) > 0
                || UnresolvedAuditsByEpochWorker::<T>::get(epoch, worker) > 0
        }

        /// O(1) task-completion gate covering both pre-draw delayed audit
        /// selections and every scheduled/provisional/challenged audit.
        ///
        /// Pending audits already live in a bounded per-task value, whose
        /// encoded vector length can be read without decoding its entries.
        pub fn has_unresolved_task_work(task_id: flchain_task_registry::TaskId) -> bool {
            PendingSelectionsByTask::<T>::get(task_id) > 0
                || PendingAudits::<T>::decode_len(task_id).unwrap_or_default() > 0
        }

        /// Pin the resolution entropy for `height` in its own
        /// `on_initialize`, exactly where spec 54 computed it, if any
        /// selection is queued there.
        pub(crate) fn pin_audit_selection_entropy(height: u64) -> Weight {
            let weights = <T as Config>::WeightInfo::audit_queue_pin();
            if AuditSelectionQueueLen::<T>::get(height) > 0
                && !AuditSelectionEntropy::<T>::contains_key(height)
            {
                AuditSelectionEntropy::<T>::insert(height, Self::audit_entropy());
            }
            weights
        }

        /// Draw `(output, score, selected)` for one queued selection.
        pub(crate) fn audit_selection_draw(
            selection: &AuditSelectionOf<T>,
            entropy: &[u8; 32],
        ) -> ([u8; 32], Perbill, bool) {
            let audit_output = derive_delayed_audit_output(selection, entropy);
            let audit_score = evaluate(&audit_output);
            (
                audit_output,
                audit_score,
                audit_score <= T::AuditProbability::get(),
            )
        }

        /// Resolve queued selections oldest-first until `budget` would be
        /// exceeded. Returns the weight actually consumed (never more than
        /// `budget`). Each entry is charged its own path, selected or not,
        /// because the draw is known before the expensive work starts.
        pub(crate) fn drain_audit_selections(now: u64, budget: Weight) -> Weight {
            let base = <T as Config>::WeightInfo::audit_queue_base();
            let step = <T as Config>::WeightInfo::audit_queue_step();
            if !budget.all_gte(base.saturating_add(step)) {
                return Weight::zero();
            }
            let Some((mut height, mut index)) = AuditSelectionCursor::<T>::get().or(Some((now, 0)))
            else {
                return Weight::zero();
            };
            let start = (height, index);
            let mut used = base;
            let mut cached: Option<(u64, u32, Option<[u8; 32]>)> = None;
            while height <= now {
                if !budget.all_gte(used.saturating_add(step)) {
                    break;
                }
                let (len, entropy) = match cached {
                    Some((h, len, entropy)) if h == height => (len, entropy),
                    _ => {
                        let len = AuditSelectionQueueLen::<T>::get(height);
                        let entropy = AuditSelectionEntropy::<T>::get(height);
                        cached = Some((height, len, entropy));
                        (len, entropy)
                    }
                };
                if index >= len {
                    used = used.saturating_add(step);
                    if len > 0 {
                        AuditSelectionQueueLen::<T>::remove(height);
                        AuditSelectionEntropy::<T>::remove(height);
                    }
                    height = height.saturating_add(1);
                    index = 0;
                    continue;
                }
                let Some(selection) = AuditSelectionQueue::<T>::get(height, index) else {
                    // Preserve the FIFO position and its outstanding liabilities.
                    sp_runtime::print("fl-pow: missing queued selection, drain halted");
                    used = used.saturating_add(step);
                    break;
                };
                let Some(entropy) = entropy else {
                    // A later block's entropy would change an already committed draw.
                    sp_runtime::print("fl-pow: missing pinned entropy, drain halted");
                    used = used.saturating_add(step);
                    break;
                };
                let (audit_output, audit_score, selected) =
                    Self::audit_selection_draw(&selection, &entropy);
                // A selection that is not drawn can still meet an audit that
                // was requested earlier (anomaly audits): that path also
                // draws a committee, so it is charged like a selected one.
                let draws_committee = selected || Self::selection_has_pending_audit(&selection);
                let mut cost = step.saturating_add(
                    <T as Config>::WeightInfo::resolve_audit_selection(draws_committee),
                );
                if draws_committee && !DelegateFallbackClosed::<T>::get() {
                    cost = cost.saturating_add(<T as Config>::WeightInfo::bootstrap_committee());
                }
                if !budget.all_gte(used.saturating_add(cost)) {
                    // The peek reads were already charged by `step`.
                    used = used.saturating_add(step);
                    break;
                }
                used = used.saturating_add(cost);
                AuditSelectionQueue::<T>::remove(height, index);
                Self::resolve_audit_selection(selection, audit_output, audit_score, selected);
                index = index.saturating_add(1);
            }
            if (height, index) != start || AuditSelectionCursor::<T>::get().is_none() {
                AuditSelectionCursor::<T>::put((height, index));
            }
            used.min(budget)
        }

        /// Unresolved selections queued for `height`, in resolution order.
        pub fn queued_audit_selections(height: u64) -> Vec<AuditSelectionOf<T>> {
            (0..AuditSelectionQueueLen::<T>::get(height))
                .filter_map(|index| AuditSelectionQueue::<T>::get(height, index))
                .collect()
        }

        fn selection_has_pending_audit(selection: &AuditSelectionOf<T>) -> bool {
            PendingAudits::<T>::get(selection.task_id)
                .iter()
                .any(|entry| {
                    entry.worker == selection.worker
                        && entry.epoch == selection.epoch
                        && entry.shard_index == selection.shard_index
                })
        }

        fn resolve_audit_selection(
            selection: AuditSelectionOf<T>,
            audit_output: [u8; 32],
            audit_score: Perbill,
            selected: bool,
        ) {
            if selected
                && !Self::schedule_audit(
                    selection.task_id,
                    &selection.worker,
                    selection.epoch,
                    selection.shard_index,
                    audit_score.deconstruct(),
                    selection.submitted_at,
                )
            {
                // Selected but no audit slot: the commitment escaped its
                // audit, so it must not earn the unaudited reward either.
                T::CommitmentObserver::on_audit_inconclusive(
                    selection.task_id,
                    selection.epoch,
                    &selection.worker,
                );
            }
            // Every pending audit for this submission gets a pinned beacon
            // and a committee in the same resolution pass.
            if Self::selection_has_pending_audit(&selection) {
                let key = super::audit_key(
                    selection.task_id,
                    &selection.worker,
                    selection.epoch,
                    selection.shard_index,
                );
                // A prior scheduling attempt may already have pinned its
                // entropy; once pinned it is immutable for this audit.
                if !AuditBeacons::<T>::contains_key(key) {
                    AuditBeacons::<T>::insert(key, (audit_output, selection.num_leaves));
                }
                Self::draw_audit_committee(
                    selection.task_id,
                    &selection.worker,
                    selection.epoch,
                    selection.shard_index,
                );
            } else {
                Self::settle_commitment_collateral(
                    super::audit_key(
                        selection.task_id,
                        &selection.worker,
                        selection.epoch,
                        selection.shard_index,
                    ),
                    false,
                );
            }
            // The delayed decision is now known. A selected audit has its
            // own independent unresolved counter; a non-selected
            // commitment becomes eligible for settlement here.
            Self::finish_audit_selection(selection.task_id, selection.epoch, &selection.worker);
        }

        /// Drain legacy cohort telemetry for one finished training epoch.
        ///
        /// Spec 39 retired norm-based audit decisions because the committed
        /// scalar is not proven to originate from training. The storage layout
        /// remains readable for compatibility, but its contents are never used
        /// to reject, audit, reward, or slash a worker.
        pub fn sweep_task_cohorts(task_id: flchain_task_registry::TaskId, epoch: u32) {
            let keys: Vec<u16> = CohortState::<T>::iter_prefix((task_id,))
                .filter(|((key_epoch, _), _)| *key_epoch == epoch)
                .map(|((_, shard_index), _)| shard_index)
                .collect();
            for shard_index in keys {
                Self::sweep_cohort_anomalies(task_id, epoch, shard_index);
            }
        }

        /// Retire one legacy cohort without making a security decision.
        pub fn sweep_cohort_anomalies(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            shard_index: u16,
        ) -> u32 {
            CohortState::<T>::remove((task_id, epoch, shard_index));
            0
        }

        /// P2b: the transcript step indices this audit probes, or `None` if
        /// no transcript check is possible.
        ///
        /// `None` has two causes and both mean UNAUDITABLE, so a verifier must
        /// abstain and the committee outcome remains `INCONCLUSIVE`: the
        /// delayed beacon has not resolved (no pinned entropy), or the
        /// commitment carried no PoTT binding at all (`num_leaves == 0`). It
        /// is never evidence for either worker `FAIL` or `PASS`.
        ///
        /// Both the worker (building its reveal) and every committee member
        /// (checking it) call this, so they cannot disagree about which steps
        /// are in scope.
        pub fn audit_steps_for(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> Option<Vec<u32>> {
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            let (beacon, num_leaves) = AuditBeacons::<T>::get(key)?;
            if num_leaves == 0 {
                return None;
            }
            Some(super::audit_step_indices(
                &beacon,
                num_leaves,
                T::AuditedStepsPerRound::get(),
            ))
        }

        /// Open a strict commit-only phase followed by a reveal-only phase.
        ///
        /// `AuditVoteDeadlines` remains the reveal-end storage consumed by
        /// existing sidecars. The additive commit deadline makes phase
        /// separation explicit on chain for both base and challenge keys.
        fn open_audit_vote_window(key: [u8; 32]) {
            let total_blocks = T::AuditVoteDeadlineBlocks::get().max(2);
            let commit_blocks = T::AuditCommitPhaseBlocks::get()
                .max(1)
                .min(total_blocks.saturating_sub(1));
            let now = frame_system::Pallet::<T>::block_number();
            AuditVoteCommitDeadlines::<T>::insert(key, now.saturating_add(commit_blocks.into()));
            AuditVoteDeadlines::<T>::insert(key, now.saturating_add(total_blocks.into()));
        }

        /// Draw the verification committee for one audit, once.
        ///
        /// Samples from the BONDED VERIFIER POOL (task-registry
        /// `VerifierList`) using the delayed audit beacon — deliberately not
        /// from the block producers, which is the whole point of P1.
        ///
        /// The delegate fallback is a BOOTSTRAP, gated by a latch: it applies
        /// only while the pool has never reached `MinAuditCommitteeSize`.
        /// Once it has, the latch closes permanently and audits are decided
        /// by verifiers alone. Without the bootstrap a fresh production chain
        /// would have a 0% effective audit rate until seven verifiers
        /// appeared; without the latch the escape hatch back to
        /// validator-decided audits would never close.
        /// S3.3: sample the CHALLENGE committee, under its own key.
        ///
        /// Deliberately not a reuse of `draw_audit_committee`: that one is
        /// keyed by the audit and capped at `MaxAuditCommittee`, while this
        /// one is capped at `MaxChallengeCommittee` and must be LARGER
        /// (`ChallengeCommitteeMultiplier`) and must exclude
        /// the original committee — a second opinion from the same people is
        /// not a second opinion.
        ///
        /// The retained base beacon fixes the entropy source. A bounded
        /// attempt number is mixed into its domain so one inconclusive retry
        /// rotates the committee without letting the caller grind over block
        /// timing.
        ///
        /// Returns false when the pool or storage bound cannot supply a
        /// committee strictly larger than the original; a challenge that
        /// cannot be adjudicated is refused rather than opened and left
        /// hanging.
        pub(crate) fn draw_challenge_committee(
            challenge: [u8; 32],
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
            challenger: &T::AccountId,
            attempt: u32,
        ) -> bool {
            if let Some(members) = AuditCommittees::<T>::get(challenge)
                && !members.is_empty()
            {
                return true;
            }
            let audit = super::audit_key(task_id, worker, epoch, shard_index);
            let Some(original) = SettledAuditCommittees::<T>::get(audit) else {
                return false;
            };
            let Some((entropy, _)) = AuditBeacons::<T>::get(audit) else {
                return false;
            };
            let Some(fingerprint) = Self::audit_runtime_fingerprint(audit) else {
                return false;
            };

            // ADR 0050: the second opinion must replay on the same runtime
            // fingerprint as the first. Spec 56 (ADR 0093): the eligible
            // verifiers come from the fingerprint index, which equals the old
            // scan of `VerifierList` in the same order.
            let mut candidates: Vec<T::AccountId> =
                flchain_task_registry::Pallet::<T>::eligible_verifiers(&fingerprint)
                    .into_iter()
                    // The second opinion is disjoint from the complete base
                    // committee and from both interested parties. In
                    // particular, the challenger cannot vote on whether its
                    // own challenge was justified.
                    .filter(|account| {
                        account != worker && account != challenger && !original.contains(account)
                    })
                    .collect();

            // The second opinion must be STRICTLY larger than the first.
            // Base the target on the recorded original committee size, not
            // just the configured minimum, and cap it by the dedicated
            // challenge-committee bound (which must exceed
            // `MaxAuditCommittee`).
            let original_size = original.len().max(1) as u32;
            let target = original_size
                .saturating_mul(T::ChallengeCommitteeMultiplier::get().max(1))
                .min(T::MaxChallengeCommittee::get().max(1))
                .max(original_size.saturating_add(1)) as usize;
            if candidates.len() < target || target > T::MaxAuditVotes::get() as usize {
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: candidates.len() as u32,
                });
                return false;
            }

            let mut members: BoundedVec<T::AccountId, T::MaxAuditVotes> = Default::default();
            let mut cursor = 0u32;
            while members.len() < target && !candidates.is_empty() {
                let draw = (
                    b"FLCHAIN-AUDIT-CHALLENGE-COMMITTEE-V1".as_slice(),
                    challenge,
                    entropy,
                    attempt,
                    cursor,
                )
                    .encode()
                    .using_encoded(sp_io::hashing::blake2_256);
                let pick = (u32::from_be_bytes([draw[0], draw[1], draw[2], draw[3]]) as usize)
                    % candidates.len();
                let member = candidates.remove(pick);
                if members.try_push(member).is_err() {
                    break;
                }
                cursor = cursor.saturating_add(1);
            }
            if members.is_empty() {
                return false;
            }
            let mut liable = members.to_vec();
            liable.push(challenger.clone());
            if !Self::retain_verifier_liabilities(audit, &liable) {
                return false;
            }
            AuditCommittees::<T>::insert(challenge, members);
            Self::open_audit_vote_window(challenge);
            true
        }

        pub(crate) fn draw_audit_committee(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> bool {
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            if let Some(members) = AuditCommittees::<T>::get(key)
                && !members.is_empty()
            {
                return true;
            }
            // Committee membership is part of the audit replay binding. Use
            // the beacon pinned when delayed selection resolved, never fresh
            // block entropy chosen at retry time.
            // Missing entropy is an infrastructure/coverage failure, not a
            // worker verdict.
            let Some((entropy, _)) = AuditBeacons::<T>::get(key) else {
                AuditsWithoutCommittee::<T>::mutate(|count| *count = count.saturating_add(1));
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: flchain_task_registry::VerifierList::<T>::get().len() as u32,
                });
                return false;
            };
            if !Self::snapshot_audit_policy(task_id, worker, epoch, shard_index) {
                AuditsWithoutCommittee::<T>::mutate(|count| *count = count.saturating_add(1));
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: flchain_task_registry::VerifierList::<T>::get().len() as u32,
                });
                return false;
            }
            let Some(fingerprint) = Self::audit_runtime_fingerprint(key) else {
                AuditsWithoutCommittee::<T>::mutate(|count| *count = count.saturating_add(1));
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: 0,
                });
                return false;
            };
            let target = T::MaxAuditCommittee::get().max(1) as usize;
            let minimum = T::MinAuditCommitteeSize::get().max(1);

            // Role overlap is allowed by task-registry, so eligibility must be
            // computed AFTER excluding the audited worker. With a raw pool of
            // seven that includes the worker, opening a six-member committee
            // would silently weaken the runtime's advertised exact 7/7
            // threshold and close the bootstrap latch too early.
            //
            // ADR 0050: only verifiers that declared the snapshotted policy's
            // runtime fingerprint can replay this audit; any other member
            // abstains and makes the 7/7 vote INCONCLUSIVE. The latch below
            // also counts matching verifiers only, so a large pool on one
            // platform cannot close the bootstrap for another.
            //
            // Spec 56 (ADR 0093): the matching verifiers are read from the
            // fingerprint index in one access. It equals the old scan of
            // `VerifierList` in the same order, so the draw below picks the
            // same members.
            let mut candidates: Vec<T::AccountId> =
                flchain_task_registry::Pallet::<T>::eligible_verifiers(&fingerprint)
                    .into_iter()
                    .filter(|account| account != worker)
                    .collect();

            // Latch: the moment the pool is big enough, the fallback is gone.
            if candidates.len() as u32 >= minimum {
                DelegateFallbackClosed::<T>::put(true);
            }

            let mut members: BoundedVec<T::AccountId, T::MaxAuditVotes> = Default::default();
            if candidates.len() as u32 >= minimum {
                // Deterministic sample without replacement, seeded by the
                // delayed beacon so no single author picks the committee.
                let mut cursor = 0u32;
                while members.len() < target.min(candidates.len() + members.len())
                    && !candidates.is_empty()
                {
                    let draw = (
                        b"FLCHAIN-AUDIT-COMMITTEE-V1".as_slice(),
                        key,
                        entropy,
                        cursor,
                    )
                        .encode()
                        .using_encoded(sp_io::hashing::blake2_256);
                    let pick = (u32::from_be_bytes([draw[0], draw[1], draw[2], draw[3]]) as usize)
                        % candidates.len();
                    let member = candidates.remove(pick);
                    if members.try_push(member).is_err() {
                        break;
                    }
                    cursor = cursor.saturating_add(1);
                }
            } else if !DelegateFallbackClosed::<T>::get() {
                // Bootstrap only: snapshot the delegate fallback so membership
                // cannot rotate mid-vote and the entire base committee can be
                // excluded from a later challenge committee.
                for member in T::AuditCommittee::members()
                    .into_iter()
                    .filter(|member| member != worker)
                {
                    if members.try_push(member).is_err() {
                        break;
                    }
                }
            }

            if members.is_empty() {
                // Pool too small AND the fallback is closed. The audit stays
                // PENDING — never deleted, never silently passed. "No
                // committee available" is a coverage failure, not a pass.
                AuditsWithoutCommittee::<T>::mutate(|count| *count = count.saturating_add(1));
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: flchain_task_registry::VerifierList::<T>::get().len() as u32,
                });
                return false;
            }

            if !Self::retain_verifier_liabilities(key, &members) {
                return false;
            }
            let size = members.len() as u32;
            AuditCommittees::<T>::insert(key, members);
            Self::open_audit_vote_window(key);
            Self::deposit_event(Event::AuditCommitteeDrawn {
                task_id,
                worker: worker.clone(),
                epoch,
                shard_index,
                size,
            });
            true
        }

        /// Queue an audit for `(task, worker, epoch, shard)`, best-effort.
        ///
        /// The single best-effort scheduling path. Runtime spec 39 reaches it
        /// through delayed VRF selection; the immediate verification outcome
        /// has no norm-derived override. Returns whether the audit is pending.
        ///
        /// * **Deduplicates** — retries or repeated scheduling must not let
        ///   `finalize_audit` resolve the same audit twice and double-count the
        ///   worker's pass/fail tallies.
        /// * **Never errors** — a full per-task buffer must not reject an
        ///   otherwise valid commitment. It used to `?`, so one task's
        ///   undrained audit queue rejected honest submissions outright.
        /// * **Never silent** — a dropped audit emits `AuditDropped`, so a
        ///   task whose effective audit rate has fallen to zero is visible.
        /// Force a post-commitment audit from an on-chain anomaly gate. Reuse
        /// final/pending evidence; never redraw a verdict or reset a deadline.
        #[frame_support::transactional]
        pub fn request_anomaly_audit(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            // Do not resurrect a terminal abstention with a new beacon under
            // an already-published worker envelope / disclosure journal key.
            if InconclusiveAuditKeys::<T>::contains_key(key) {
                return Ok(());
            }
            if AuditResults::<T>::get(task_id)
                .iter()
                .any(|r| &r.worker == worker && r.epoch == epoch && r.shard_index == shard_index)
                || PendingAudits::<T>::get(task_id).iter().any(|r| {
                    &r.worker == worker && r.epoch == epoch && r.shard_index == shard_index
                })
            {
                return Ok(());
            }
            let commitment = Self::commitments_at(task_id, epoch)
                .into_iter()
                .find(|c| &c.worker == worker && c.epoch == epoch && c.shard_index == shard_index)
                .ok_or(Error::<T>::TranscriptMetaMissing)?;
            let num_leaves = commitment
                .transcript_meta
                .ok_or(Error::<T>::TranscriptMetaMissing)?
                .num_leaves;
            let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            if !CommitmentCollaterals::<T>::contains_key(key) {
                Self::lock_commitment_collateral(task_id, worker, epoch, shard_index)?;
            }
            ensure!(
                Self::schedule_audit(task_id, worker, epoch, shard_index, 0, now),
                Error::<T>::TooManyPendingAudits
            );
            Self::queue_audit_selection(
                now.saturating_add(T::AuditEntropyDelayBlocks::get().max(1) as u64),
                AuditSelectionOf::<T> {
                    worker: worker.clone(),
                    task_id,
                    epoch,
                    shard_index,
                    // A later anomaly request uses the stored pre-output (zero
                    // for batches). The derivation also binds account, scope,
                    // request block and fresh delayed entropy.
                    vrf_pre_output: commitment.vrf_output.pre_output,
                    submitted_at: now,
                    num_leaves,
                },
            )
        }

        pub fn final_audit_verdict(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> Option<bool> {
            AuditResults::<T>::get(task_id)
                .iter()
                .find(|r| &r.worker == worker && r.epoch == epoch && r.shard_index == shard_index)
                .map(|r| r.passed)
        }

        pub(crate) fn schedule_audit(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
            audit_score_parts: u32,
            requested_at: u64,
        ) -> bool {
            if PendingAudits::<T>::get(task_id).iter().any(|entry| {
                &entry.worker == worker && entry.epoch == epoch && entry.shard_index == shard_index
            }) {
                return true;
            }
            let pushed = PendingAudits::<T>::mutate(task_id, |entries| {
                entries
                    .try_push(AuditRequestOf::<T> {
                        worker: worker.clone(),
                        task_id,
                        epoch,
                        shard_index,
                        audit_score_parts,
                        requested_at,
                    })
                    .is_ok()
            });
            if pushed {
                UnresolvedAuditsByEpochWorker::<T>::mutate(epoch, worker, |count| {
                    *count = count.saturating_add(1);
                });
                Self::note_open_audit_work(worker);
                // Snapshot only after the bounded queue accepted the audit.
                // A full queue must not leave an orphan policy snapshot that
                // makes an unscheduled audit look live to sidecars.
                let _ = Self::snapshot_audit_policy(task_id, worker, epoch, shard_index);
            }
            let event = if pushed {
                Event::AuditScheduled {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                }
            } else {
                Event::AuditDropped {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                }
            };
            Self::deposit_event(event);
            pushed
        }

        pub(crate) fn adjust_task_epoch_difficulty(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        ) {
            let Some(observed_round_time_ms) = Self::epoch_round_time_ms(task_id, epoch) else {
                return;
            };
            // The finished task epoch's submission range has been consumed.
            EpochSubmissionRange::<T>::remove(task_id, epoch);

            let previous_k = CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get());
            let new_k = super::adjust_difficulty(
                previous_k,
                observed_round_time_ms,
                T::TargetRoundTimeMs::get(),
                T::MinTrainSteps::get(),
                <T as Config>::MaxTrainSteps::get(),
            );

            if new_k == previous_k {
                return;
            }

            CurrentDifficultyK::<T>::put(new_k);
            Self::deposit_event(Event::DifficultyAdjusted {
                epoch,
                previous_k,
                new_k,
                observed_round_time_ms,
            });
        }
    }
}

/// Difficulty adjustment and legacy cohort-state retirement run when a TASK
/// training epoch advances, keyed by `(task, finished_epoch, shard)` — never
/// on the DPoS session index, which is unrelated to `commitment.epoch`.
impl<T: pallet::Config> flchain_task_registry::TaskEpochObserver for pallet::Pallet<T> {
    fn on_task_epoch_advanced(task_id: flchain_task_registry::TaskId, finished_epoch: u32) {
        if finished_epoch == 0 {
            return;
        }
        pallet::Pallet::<T>::adjust_task_epoch_difficulty(task_id, finished_epoch);
        pallet::Pallet::<T>::sweep_task_cohorts(task_id, finished_epoch);
    }
}

/// ADR 0050: task-registry schedules a task only on workers that declared
/// the runtime fingerprint of the policy its audits will replay under.
impl<T: pallet::Config> flchain_task_registry::TaskRuntimeFingerprint for pallet::Pallet<T> {
    fn pin_task_runtime_fingerprint(
        task_id: flchain_task_registry::TaskId,
    ) -> flchain_task_registry::TaskRuntimeRequirement {
        use flchain_task_registry::TaskRuntimeRequirement;
        let pinned = pallet::TaskAuditPolicies::<T>::get(task_id);
        let Some(policy_id) = pinned.or_else(pallet::DefaultAuditPolicy::<T>::get) else {
            return TaskRuntimeRequirement::Unrestricted;
        };
        let Some(policy) = pallet::AuditPolicies::<T>::get(policy_id) else {
            return TaskRuntimeRequirement::Unresolvable;
        };
        if pinned.is_none() {
            // Pin the genesis default so a later default change cannot make
            // the audit-time policy differ from the one assignment used.
            pallet::TaskAuditPolicies::<T>::insert(task_id, policy_id);
            pallet::Pallet::<T>::deposit_event(pallet::Event::TaskAuditPolicyAssigned {
                task_id,
                policy_id,
            });
        }
        TaskRuntimeRequirement::Fingerprint(policy.model_runtime_fingerprint)
    }
}

impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(_epoch: u32) {
        // DPoS epochs are session indices; fl-pow maintenance is task-epoch
        // driven via `TaskEpochObserver`.
    }
}
