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

#[cfg(test)]
mod tests;

mod types;
mod verification;
mod vrf;
pub mod weights;

pub use weights::WeightInfo;

use codec::Encode;
use frame_support::BoundedVec;
// The pallet module has its own `use sp_std::vec::Vec`, but the free
// functions below sit OUTSIDE it and compile under `no_std` in the wasm
// runtime, where `Vec` is not in the prelude.
use sp_std::vec::Vec;

pub use difficulty::adjust_difficulty;
pub use dp_budget::{DP_SIGMA_QUANT_SCALE, LN_INV_DELTA_MILLI, round_epsilon_milli};
pub use pallet::*;
pub use types::{
    AuditRequest, AuditRequestData, AuditResult, AuditResultData, AuditSelection,
    AuditSelectionData, AuxiliaryCommitmentPayloadData, DP_ACCOUNTANT_ID_RDP, DpPolicyData,
    GradientCommitment, GradientCommitmentData, IntegerCommitmentPayload,
    IntegerCommitmentPayloadData, MAX_WORKER_STD_QUANTIZED, ModProofPayload, ModProofPayloadData,
    NO_BASELINE_STD_SENTINEL, PublicParamsPayload, PublicParamsPayloadData, RangeProofPayload,
    RangeProofPayloadData, SquareProofPayloadData, TrainingTranscriptMetaData,
    V21_QUANTIZATION_VERSION, VectorCommitmentMetaData, VerificationContext, VerificationOutcome,
    VrfOutput, VrfOutputData, WorkerRecord,
};
pub(crate) use verification::validate_public_params_payload;
pub use verification::{
    PARAMS_BINDING_DOMAIN, VerificationError, ceremony_params_id, verify_commitment,
};
pub use vrf::{
    construct_vrf_input, derive_vrf_output, encode_vrf_proof, evaluate, verify_vrf_proof,
};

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
}

/// Source of the audit committee that resolves probabilistic audits by
/// threshold vote. The runtime wires this to the active DPoS delegate set
/// (validators double as the verification committee during early testnets).
pub trait AuditCommitteeProvider<AccountId> {
    fn is_member(who: &AccountId) -> bool;
    fn member_count() -> u32;
}

pub type BlobOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxProofBytes>;
pub type GradientCommitmentOf<T> =
    GradientCommitmentData<<T as frame_system::Config>::AccountId, BlobOf<T>>;
pub type PublicParamsOf<T> = PublicParamsPayloadData<BlobOf<T>>;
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
/// `beacon` MUST be the DELAYED audit beacon. A forced (no-baseline) audit
/// is deterministic — a worker knows its first submission will be audited —
/// so indices derivable from anything available at submission time would let
/// it fabricate every step except the probed ones, and the transcript would
/// prove nothing.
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
    passed: bool,
    audit_score_bps: u16,
    evidence_hash: &Option<[u8; 32]>,
    nonce: &[u8; 32],
) -> [u8; 32] {
    (
        b"FLCHAIN-AUDIT-VOTE-COMMIT-V1".as_slice(),
        voter,
        audit_key,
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
        traits::{One, SaturatedConversion, Saturating},
    };
    use sp_std::vec::Vec;

    use super::{
        AuditCommitteeProvider, AuditRequestOf, AuditResultOf, AuditSelectionOf, FlPowObserver,
        GradientCommitmentOf, MAX_WORKER_STD_QUANTIZED, NO_BASELINE_STD_SENTINEL, PublicParamsOf,
        VerificationContext, VerificationError, WorkerRecord, audit_submission_context_hash,
        derive_delayed_audit_output, evaluate, validate_public_params_payload, verify_commitment,
    };
    use crate::weights::WeightInfo;

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        #[pallet::constant]
        type MaxProofBytes: Get<u32>;

        #[pallet::constant]
        type MaxVerifiedCommitmentsPerTask: Get<u32>;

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

        #[pallet::constant]
        type MaxNormDeviationMultiplier: Get<u128>;

        /// Minimum acceptable quantized DP sigma (noise multiplier).
        ///
        /// Commitments declaring a smaller sigma are rejected, so workers must
        /// actually add differential-privacy noise rather than submitting a
        /// placeholder DP attestation. The scale is the fixed-point factor the
        /// FL worker uses to quantize sigma; a value of `0` disables the floor.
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
        /// keeps the on-chain DP budget meaningful for real noise levels.
        #[pallet::constant]
        type MaxDpSigmaQuantized: Get<u64>;

        /// Upper bound on the self-reported `num_samples` per round.
        ///
        /// `num_samples` is passed straight to the rewards observer as the
        /// contribution weight, so without a bound a worker could inflate its
        /// contribution arbitrarily; zero (no data) must also be rejected.
        #[pallet::constant]
        type MaxSamplesPerRound: Get<u32>;

        /// Upper bound on the committed vector length (`vector_meta.vector_len`).
        ///
        /// The aggregation pallet opens `min(sketch_dim, vector_len)`
        /// coordinates against the committed update, so an absurd vector_len
        /// must not be accepted untouched. The lower bound (`vector_len >=
        /// sketch_dim`) is enforced structurally against the task's sketch
        /// config at verification time.
        #[pallet::constant]
        type MaxVectorLen: Get<u32>;

        /// Permit the hardcoded small RSA demo modulus.
        ///
        /// This must be `false` in production runtimes. Local dev and tests can
        /// set it to `true` so demo commitments remain fast and deterministic.
        #[pallet::constant]
        type AllowInsecureDemoParams: Get<bool>;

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

        /// P2b: how many transcript steps (`m`) one audit re-executes.
        ///
        /// This is the whole cost/soundness dial. A worker that skipped a
        /// fraction `j/k` of its steps evades all `m` probes with probability
        /// `((k−j)/k)^m`, while the audit costs `m/k` of the round — with
        /// `k = 500, m = 3` that is 0.6%, which is what makes a high audit
        /// rate affordable at all.
        #[pallet::constant]
        type AuditedStepsPerRound: Get<u32>;

        /// S4: robust z cutoff for the cohort anomaly check, ×100
        /// (`350` = 3.5). Exceeding it FLAGS FOR AUDIT — it never rejects.
        #[pallet::constant]
        type MaxCohortZX100: Get<u32>;

        /// S4: floor on the cohort MAD, in basis points of the cohort
        /// median. Honest workers all clip to the same `max_grad_norm`, so
        /// their norms cluster and MAD is frequently zero; unfloored, z is
        /// then infinite for every worker that is not identical.
        #[pallet::constant]
        type CohortMadFloorBps: Get<u16>;

        /// S4: minimum peers before the cohort check runs. Median/MAD are
        /// not estimators below ~5 samples, and single-worker rounds must
        /// stay byte-identical to their pre-S4 behaviour.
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

        /// Epochs that must elapse past a task's current epoch before
        /// permissionless pruning may reclaim that epoch's bounded storage.
        #[pallet::constant]
        type PruneRetentionEpochs: Get<u32>;

        /// Default on-chain DP budget ceiling per `(worker, task)` pair, in
        /// milli-epsilon units (e.g. `8_000` = epsilon 8.0 at delta 1e-5).
        ///
        /// Each verified commitment charges a conservative per-round epsilon
        /// estimate (`dp_budget::round_epsilon_milli`, no-subsampling zCDP
        /// bound — see docs/PRIVACY.md); once the accumulated spend would
        /// exceed the ceiling, further submissions are rejected with
        /// `DpBudgetExhausted`. `0` disables enforcement. Genesis-overridable
        /// via [`DpBudgetLimit`] (dev chains disable it; the Python
        /// `RDPAccountant` remains the tight tracker).
        #[pallet::constant]
        type MaxDpBudgetMilli: Get<u64>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn task_public_params)]
    pub type TaskPublicParams<T: Config> =
        StorageMap<_, Blake2_128Concat, flchain_task_registry::TaskId, PublicParamsOf<T>>;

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

    #[pallet::storage]
    #[pallet::getter(fn verified_commitments)]
    pub type VerifiedCommitments<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<GradientCommitmentOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    #[pallet::storage]
    #[pallet::getter(fn pending_audits)]
    pub type PendingAudits<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<AuditRequestOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    #[pallet::storage]
    #[pallet::getter(fn pending_audit_selections)]
    pub type PendingAuditSelections<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u64,
        BoundedVec<AuditSelectionOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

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

    /// S4: lean per-cohort norm index, `(task, epoch, shard) -> [(worker,
    /// norm)]`.
    ///
    /// A DEDICATED index, not an optimisation. The only other on-chain home
    /// of `gradient_norm_quantized` is `VerifiedCommitments`, whose entries
    /// carry range proofs with up to 8 auxiliary blobs of `MaxProofBytes` —
    /// hundreds of KB per submission. Reading that vector to compute a
    /// median would put the whole task's proof material in every block's
    /// PoV. This holds `(AccountId, u128)` only: ~2.5 KB at 64 members.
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

    /// P1: block by which an audit's committee must have committed AND
    /// revealed. After it, `close_audit_vote` tallies whatever arrived.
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
        BoundedVec<AuditResultOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    #[pallet::storage]
    pub type EpochSubmissionRange<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u32,        // epoch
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

    /// Active DP budget ceiling in milli-epsilon (`0` = enforcement
    /// disabled). Configured at genesis (dev/local chains set `0`; production
    /// leaves it at the strict `Config::MaxDpBudgetMilli` default) — the same
    /// one-binary/two-policies pattern as [`AllowDemoParams`].
    #[pallet::storage]
    #[pallet::getter(fn dp_budget_limit_milli)]
    pub type DpBudgetLimit<T: Config> = StorageValue<_, u64, ValueQuery, DefaultDpBudgetLimit<T>>;

    /// Cumulative conservative DP spend in milli-epsilon per
    /// `(worker, task)` pair (M7). The budget is intentionally scoped per
    /// task — a task defines one dataset/model engagement, and a fresh task
    /// starts a fresh ceiling — rather than folded into the global
    /// `WorkerRecord` (which is a per-worker baseline, not per-task; a
    /// per-task map also prunes naturally with the task).
    ///
    /// There is deliberately NO intra-task reset/refund path: the Python
    /// `RDPAccountant` tracks the true cumulative spend off-chain, and an
    /// on-chain reset would let a worker launder a spent budget by re-running
    /// the same submissions under a fresh counter. Recovery happens by opening
    /// a new task, not by resetting this map.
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

    #[pallet::type_value]
    pub fn DefaultAllowInsecureDemoParams<T: Config>() -> bool {
        T::AllowInsecureDemoParams::get()
    }

    /// Whether this chain accepts the insecure small RSA demo group in
    /// `set_public_params`. Configured at genesis (dev/local set `true`;
    /// production leaves it at the strict `Config::AllowInsecureDemoParams`
    /// default of `false`). Making it a genesis value lets one runtime binary
    /// serve a permissive dev chain and a strict production chain.
    #[pallet::storage]
    #[pallet::getter(fn allow_insecure_demo_params)]
    pub type AllowDemoParams<T: Config> =
        StorageValue<_, bool, ValueQuery, DefaultAllowInsecureDemoParams<T>>;

    /// Whether commitments MUST carry the PoTT binding (`transcript_meta`)
    /// to be accepted (P2a of docs/FLPOW_SECURITY.md S1). Genesis-configured,
    /// same one-binary/two-policies pattern as [`AllowDemoParams`].
    ///
    /// Defaults to `false` so the existing devnet keeps running while the
    /// worker side rolls out. A chain that leaves it `false` has NO
    /// compute-integrity guarantee — a commitment without a transcript is
    /// unauditable, and the audit path must score it as a failure rather than
    /// a pass. Production genesis sets it `true`.
    #[pallet::storage]
    #[pallet::getter(fn require_transcript)]
    pub type RequireTranscript<T: Config> = StorageValue<_, bool, ValueQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        PublicParamsStored {
            task_id: flchain_task_registry::TaskId,
        },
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
        /// pool for this audit. `size` = 0 marks the bootstrap fallback (the
        /// legacy delegate provider decides this one).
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
        /// S4: the deferred whole-cohort sweep flagged workers for audit.
        /// Flag-only — a slash still requires a committee verdict.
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
        /// Spec 23: a VRF-selected audit could NOT be scheduled because the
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
    }

    #[pallet::error]
    pub enum Error<T> {
        TaskNotFound,
        PublicParamsMissing,
        WorkerMismatch,
        TooManyVerifiedCommitments,
        InvalidPublicParams,
        InvalidBigUintEncoding,
        ModelMismatch,
        VerificationProfileMismatch,
        SketchMetadataMissing,
        SketchMetadataInvalid,
        ParamsIdMismatch,
        /// Production chains require `params_id` to be derived from the
        /// supplied ceremony `transcript_hash`
        /// (`params_id == ceremony_params_id(transcript_hash, ...)`); the
        /// binding is missing or does not match.
        CeremonyBindingInvalid,
        /// The committed DP policy is degenerate (zero sample rate, sample
        /// rate above 1000 milli, zero clip norm, or an unsupported
        /// accountant id).
        DpPolicyInvalid,
        /// The conservative on-chain DP spend estimate for this submission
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
        /// LOW-10: `update_worker_record` received a `std_norm_quantized` at or
        /// above [`MAX_WORKER_STD_QUANTIZED`] that is not the exact
        /// [`NO_BASELINE_STD_SENTINEL`]. A calibrated std that large would
        /// make the deviation test admit any plausible norm.
        InvalidWorkerRecordStats,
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
        /// Spec 23: the submitter holds a (persistent) task assignment but is
        /// no longer a REGISTERED worker — `deregister_worker` dropped its
        /// capabilities and the unbonding path releases its bond, so it has
        /// no stake left to slash. Re-register to keep submitting.
        WorkerNotRegistered,
    }

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        /// Whether the chain accepts the insecure demo RSA group. Dev/local
        /// chain specs set this `true`; production omits it so it defaults to
        /// the strict `Config::AllowInsecureDemoParams` (`false`).
        pub allow_insecure_demo_params: bool,
        /// Active DP budget ceiling in milli-epsilon (`0` disables). Dev and
        /// local chain specs set `0`; production omits it so it defaults to
        /// the strict `Config::MaxDpBudgetMilli`.
        pub dp_budget_limit_milli: u64,
        /// Whether commitments must carry the PoTT binding (P2a). Dev/local
        /// chain specs leave this `false` while the worker side rolls out;
        /// production genesis sets it `true` — without it the chain has no
        /// compute-integrity guarantee at all.
        pub require_transcript: bool,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                allow_insecure_demo_params: T::AllowInsecureDemoParams::get(),
                dp_budget_limit_milli: T::MaxDpBudgetMilli::get(),
                require_transcript: false,
                _config: Default::default(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            AllowDemoParams::<T>::put(self.allow_insecure_demo_params);
            DpBudgetLimit::<T>::put(self.dp_budget_limit_milli);
            RequireTranscript::<T>::put(self.require_transcript);
        }
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
            let resolve_at = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            let count = PendingAuditSelections::<T>::decode_len(resolve_at).unwrap_or(0) as u32;
            Self::resolve_audit_selections(resolve_at);
            <T as Config>::WeightInfo::on_initialize(count)
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(<T as Config>::WeightInfo::set_public_params())]
        pub fn set_public_params(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            params: PublicParamsOf<T>,
            transcript_hash: [u8; 32],
        ) -> DispatchResult {
            ensure_root(origin)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            validate_public_params_payload(
                &params,
                &task,
                AllowDemoParams::<T>::get(),
                &transcript_hash,
            )
            .map_err(Self::map_verification_error)?;
            TaskPublicParams::<T>::insert(task_id, params);
            Self::deposit_event(Event::PublicParamsStored { task_id });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(<T as Config>::WeightInfo::update_worker_record())]
        pub fn update_worker_record(
            origin: OriginFor<T>,
            worker: T::AccountId,
            avg_norm_quantized: u128,
            std_norm_quantized: u128,
        ) -> DispatchResult {
            ensure_root(origin)?;
            // LOW-10: a calibrated std at or above MAX_WORKER_STD_QUANTIZED
            // would make `allowed_deviation = multiplier * std` admit any
            // plausible gradient norm. The exact no-baseline sentinel is the
            // one exception: bootstrap / first-round workers use it so the
            // verifier falls back to the absolute bound and forces an audit
            // (Codex P2). Reject every other value in the sentinel range.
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
        // HIGH-1: this dispatchable mutates CohortState and then performs three
        // fallible bounded-vec pushes (PendingAudits, PendingAuditSelections,
        // VerifiedCommitments). Without a transaction, an Err from a later push
        // would leave the earlier writes behind — phantom audits / a recorded
        // norm for a submission that did not actually verify, which could
        // enable an unfair slash. `#[frame_support::transactional]` rolls all
        // of it back.
        #[frame_support::transactional]
        pub fn submit_commitment(
            origin: OriginFor<T>,
            commitment: GradientCommitmentOf<T>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(commitment.worker == who, Error::<T>::WorkerMismatch);

            ensure!(
                !SubmittedCommitments::<T>::get((
                    &who,
                    commitment.task_id,
                    commitment.epoch,
                    commitment.shard_index
                )),
                Error::<T>::DuplicateCommitment
            );

            let task = flchain_task_registry::Pallet::<T>::tasks(commitment.task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssigned
            );
            let assigned = flchain_task_registry::Pallet::<T>::assignments_for(commitment.task_id)
                .iter()
                .any(|assignment| {
                    assignment.worker_id == who && assignment.shard_index == commitment.shard_index
                });
            ensure!(assigned, Error::<T>::WorkerNotAssigned);
            // Assignment membership alone is not enough: task assignments are
            // computed once and persist for the task's lifetime, while
            // `deregister_worker` (+ `claim_unbonded_worker` after the
            // unbonding delay) releases the bond without touching them. A
            // deregistered account would otherwise keep submitting — and keep
            // earning — with ZERO stake at risk, which is exactly the
            // slash-evasion A2 set out to close. Require a live registration.
            ensure!(
                flchain_task_registry::WorkerCapabilities::<T>::contains_key(&who),
                Error::<T>::WorkerNotRegistered
            );
            let params = TaskPublicParams::<T>::get(commitment.task_id)
                .ok_or(Error::<T>::PublicParamsMissing)?;
            // A production-style chain enables the on-chain DP budget.  Such
            // submissions must use the spec-16 policy-bound attestation; if
            // `None` remained accepted, a worker could omit sample rate, clip
            // norm and accountant identity while still consuming budget under
            // a claimed sigma. Dev/local chains keep the zero-budget legacy
            // compatibility path.
            let dp_budget_limit = DpBudgetLimit::<T>::get();
            if dp_budget_limit > 0 {
                ensure!(commitment.dp_policy.is_some(), Error::<T>::DpPolicyInvalid);
            }
            let worker_record = WorkerRecords::<T>::get(&who);
            let submission_block =
                frame_system::Pallet::<T>::block_number().saturated_into::<u64>();

            // MED-4 / VRF freshness: the audit VRF proof is bound to THIS
            // block's parent hash + block number, which the worker cannot know
            // when it signs the proof. The worker must therefore sign against
            // the most recent hash it has seen (the just-finalized parent) and
            // have its transaction included in the very next block; if the tx
            // lands in a later block the parent hash differs, the proof fails
            // verification, and the worker must RETRY with the new context.
            // This cannot be safely relaxed to "current or previous adjacent
            // block": accepting a stale context would let a worker choose
            // between a small set of audit scores (grinding the ≤AuditProbability
            // selection), so the freshness requirement is load-bearing.
            let parent_hash = frame_system::Pallet::<T>::parent_hash();
            let hash_bytes = parent_hash.as_ref();
            let submission_context_hash =
                audit_submission_context_hash(hash_bytes, submission_block);

            let context = VerificationContext {
                min_train_steps: CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get()),
                max_train_steps: T::MaxTrainSteps::get(),
                audit_probability: T::AuditProbability::get(),
                max_norm_deviation_multiplier: T::MaxNormDeviationMultiplier::get(),
                min_dp_sigma_quantized: T::MinDpSigmaQuantized::get(),
                max_dp_sigma_quantized: T::MaxDpSigmaQuantized::get(),
                max_samples_per_round: T::MaxSamplesPerRound::get(),
                max_vector_len: T::MaxVectorLen::get(),
                block_hash: submission_context_hash,
                worker_record,
                task_id: commitment.task_id,
                require_transcript: RequireTranscript::<T>::get(),
            };
            let outcome = verify_commitment(&commitment, &task, &params, &context)
                .map_err(Self::map_verification_error)?;

            // M7: conservative on-chain DP budget per (worker, task). The
            // estimate ignores subsampling amplification, so it upper-bounds
            // the true spend for any declared sample rate; the Python
            // RDPAccountant remains the tight tracker (docs/PRIVACY.md).
            let mut dp_charge: Option<(u64, u64)> = None;
            if dp_budget_limit > 0 {
                let round_epsilon_milli = crate::dp_budget::round_epsilon_milli(
                    commitment.dp_sigma_quantized,
                    commitment.num_steps,
                );
                // MED-5: `u64::MAX` is the infinite-spend sentinel returned for
                // a ZERO sigma. Even an unbounded ceiling (`u64::MAX`) would
                // otherwise accept the noiseless submission, because
                // `spent.saturating_add(u64::MAX) == u64::MAX` passes the
                // `<= limit` test exactly at the boundary. Reject the sentinel
                // outright: any sigma that makes the DP estimate infinite is a
                // budget violation, whatever the configured limit.
                ensure!(
                    round_epsilon_milli != u64::MAX,
                    Error::<T>::DpBudgetExhausted
                );
                let spent = DpBudgetSpentMilli::<T>::get(&who, commitment.task_id);
                let new_spent = spent.saturating_add(round_epsilon_milli);
                ensure!(new_spent <= dp_budget_limit, Error::<T>::DpBudgetExhausted);
                dp_charge = Some((round_epsilon_milli, new_spent));
            }

            // S4: cohort-relative anomaly. The self-history check above
            // detects *change*; a worker that has fabricated consistently is
            // consistent with itself and sails through it. This compares
            // against the peers on the same shard of the same epoch.
            //
            // Flag-only, never reject: the cohort does not exist until peers
            // have submitted, so a rejection rule would be order-dependent —
            // the adversary submits first and escapes entirely. Early
            // submitters are covered instead by the deferred whole-cohort
            // sweep at the epoch boundary (`sweep_cohort_anomalies`).
            let cohort_flag = {
                let peers = CohortState::<T>::get((
                    commitment.task_id,
                    commitment.epoch,
                    commitment.shard_index,
                ));
                let norms: Vec<u128> = peers.iter().map(|(_, norm)| *norm).collect();
                crate::verification::cohort_should_audit(
                    &norms,
                    commitment.gradient_norm_quantized,
                    T::MaxCohortZX100::get(),
                    T::CohortMadFloorBps::get(),
                    T::MinCohortSize::get(),
                )
            };
            // Record this norm for the peers who submit after us. Full is
            // not an error: the bound equals the per-task commitment cap, so
            // it can only bind alongside a full commitment vector, and a
            // missing entry only makes the statistic slightly less informed.
            CohortState::<T>::mutate(
                (commitment.task_id, commitment.epoch, commitment.shard_index),
                |entries| {
                    if !entries.iter().any(|(account, _)| account == &who) {
                        let _ = entries.try_push((who.clone(), commitment.gradient_norm_quantized));
                    }
                },
            );

            // A worker without a calibrated baseline is forced into the audit
            // set immediately rather than passed through on trust.
            if outcome.should_audit || cohort_flag {
                PendingAudits::<T>::try_mutate(commitment.task_id, |entries| {
                    entries
                        .try_push(AuditRequestOf::<T> {
                            worker: who.clone(),
                            task_id: commitment.task_id,
                            epoch: commitment.epoch,
                            shard_index: commitment.shard_index,
                            audit_score_parts: 0,
                            requested_at: submission_block,
                        })
                        .map_err(|_| Error::<T>::TooManyPendingAudits)
                })?;
                // The forced entry is a real scheduled audit — emit the same
                // event the VRF path does, or event-driven tooling never
                // learns the audit exists (it sat in PendingAudits with
                // CommitmentVerified reporting should_audit: false).
                Self::deposit_event(Event::AuditScheduled {
                    task_id: commitment.task_id,
                    worker: who.clone(),
                    epoch: commitment.epoch,
                    shard_index: commitment.shard_index,
                });
            }

            let delay = T::AuditEntropyDelayBlocks::get().max(1) as u64;
            let resolve_at = submission_block.saturating_add(delay);
            PendingAuditSelections::<T>::try_mutate(resolve_at, |entries| {
                entries
                    .try_push(AuditSelectionOf::<T> {
                        worker: who.clone(),
                        task_id: commitment.task_id,
                        epoch: commitment.epoch,
                        shard_index: commitment.shard_index,
                        vrf_pre_output: commitment.vrf_output.pre_output,
                        submitted_at: submission_block,
                        // Carried forward so beacon resolution can pin the
                        // audited steps without re-scanning the task's
                        // commitment vector. 0 = no PoTT binding.
                        num_leaves: commitment
                            .transcript_meta
                            .map(|meta| meta.num_leaves)
                            .unwrap_or(0),
                    })
                    .map_err(|_| Error::<T>::TooManyPendingAudits)
            })?;

            let mut verified_commitment = commitment.clone();
            verified_commitment.submitted_at = submission_block;
            VerifiedCommitments::<T>::try_mutate(commitment.task_id, |entries| {
                entries
                    .try_push(verified_commitment)
                    .map_err(|_| Error::<T>::TooManyVerifiedCommitments)
            })?;

            SubmittedCommitments::<T>::insert(
                (
                    &who,
                    commitment.task_id,
                    commitment.epoch,
                    commitment.shard_index,
                ),
                true,
            );

            if let Some((round_epsilon_milli, total_spent_milli)) = dp_charge {
                DpBudgetSpentMilli::<T>::insert(&who, commitment.task_id, total_spent_milli);
                Self::deposit_event(Event::DpBudgetCharged {
                    task_id: commitment.task_id,
                    worker: who.clone(),
                    round_epsilon_milli,
                    total_spent_milli,
                });
            }

            EpochSubmissionRange::<T>::mutate(commitment.epoch, |range| {
                let (min_b, max_b) = range.unwrap_or((submission_block, submission_block));
                *range = Some((min_b.min(submission_block), max_b.max(submission_block)));
            });

            // Derive the reward-side contribution directly from this verified
            // on-chain fact. Uniqueness per (worker, task, epoch, shard) is
            // guaranteed by the SubmittedCommitments dedup above.
            T::CommitmentObserver::on_verified_commitment(
                commitment.task_id,
                commitment.epoch,
                &who,
                commitment.shard_index,
                commitment.num_samples,
                commitment.num_steps,
                matches!(
                    task.verification_profile,
                    flchain_task_registry::VerificationProfile::V2Sketch
                ),
            );

            Self::deposit_event(Event::CommitmentVerified {
                task_id: commitment.task_id,
                worker: who,
                // Report what actually happened: a forced (no-baseline) audit
                // was hardcoded to `false` here, so the event contradicted
                // the PendingAudits entry it had just written.
                should_audit: outcome.should_audit,
                audit_score_parts: 0,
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

        /// Cast a committee vote on a pending audit.
        ///
        /// Replaces the former Root-only `resolve_audit`: the audit verdict is
        /// now a threshold decision of the audit committee (the active DPoS
        /// delegate set). Each member re-executes the audited round off-chain
        /// and votes; once `ceil(2c/3)` members agree on a verdict the audit
        /// resolves, the result is recorded, and the rewards pallet is
        /// notified. Root cannot forge an audit outcome.
        #[pallet::call_index(4)]
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
        // HIGH-1: clears the live vote map BEFORE the fallible `finalize_audit`
        // runs. If finalize_audit errors (e.g. the pending audit was already
        // resolved, or the audit-result buffer is full) the cleared votes would
        // be lost with no verdict recorded. Transactional rollback keeps the
        // audit resumable.
        #[frame_support::transactional]
        pub fn vote_audit(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            // P1: once a committee has been SAMPLED for this audit, the
            // plaintext path is closed — a bare verdict is copyable by the
            // next voter, which is what commit-reveal exists to prevent.
            // The legacy path survives only for audits drawn during the
            // bootstrap (empty committee entry) or before P1.
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            ensure!(
                !matches!(AuditCommittees::<T>::get(key), Some(ref m) if !m.is_empty()),
                Error::<T>::CommitRevealRequired
            );
            ensure!(
                T::AuditCommittee::is_member(&voter),
                Error::<T>::NotCommitteeMember
            );
            // The audit must actually be pending.
            ensure!(
                PendingAudits::<T>::get(task_id).iter().any(|entry| {
                    entry.worker == worker
                        && entry.epoch == epoch
                        && entry.shard_index == shard_index
                }),
                Error::<T>::AuditNotFound
            );

            let key = (task_id, worker.clone(), epoch, shard_index);
            let votes = AuditVotes::<T>::try_mutate(
                &key,
                |votes| -> Result<
                    BoundedVec<(T::AccountId, bool, u16), T::MaxAuditVotes>,
                    DispatchError,
                > {
                    ensure!(
                        !votes.iter().any(|(existing, _, _)| existing == &voter),
                        Error::<T>::DuplicateAuditVote
                    );
                    votes
                        .try_push((voter.clone(), passed, audit_score_bps))
                        .map_err(|_| Error::<T>::TooManyAuditVotes)?;
                    Ok(votes.clone())
                },
            )?;
            Self::deposit_event(Event::AuditVoteCast {
                task_id,
                worker: worker.clone(),
                epoch,
                shard_index,
                voter,
                passed,
            });

            // Threshold: ceil(2c/3) of the current committee — tallied over
            // votes from CURRENT members only. Membership is checked when a
            // vote is cast, but an audit outstanding across a session
            // rotation (sessions turn over every ~10 min, re-execution can
            // take longer) otherwise counted departed delegates' votes
            // against the new committee's threshold, letting a coalition
            // that never simultaneously held the committee decide a verdict.
            let members = T::AuditCommittee::member_count().max(1);
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let live_votes: Vec<_> = votes
                .iter()
                .filter(|(voter, _, _)| T::AuditCommittee::is_member(voter))
                .collect();
            let pass_votes = live_votes.iter().filter(|(_, p, _)| *p).count() as u32;
            let fail_votes = live_votes.len() as u32 - pass_votes;

            let verdict = if pass_votes >= threshold {
                Some(true)
            } else if fail_votes >= threshold {
                Some(false)
            } else {
                None
            };
            let Some(final_passed) = verdict else {
                return Ok(());
            };

            // Final score: average of the winning side's reported scores.
            let (score_sum, score_count) = live_votes
                .iter()
                .filter(|(_, p, _)| *p == final_passed)
                .fold((0u64, 0u64), |(sum, count), (_, _, score)| {
                    (sum + *score as u64, count + 1)
                });
            let audit_score_bps = (score_sum / score_count.max(1)) as u16;

            AuditVotes::<T>::remove(&key);
            Self::finalize_audit(
                task_id,
                worker,
                epoch,
                shard_index,
                final_passed,
                audit_score_bps,
            )
        }

        /// Prune verified commitments for `task_id` from epochs strictly before
        /// `before_epoch`, reclaiming slots in the per-task `VerifiedCommitments`
        /// buffer.
        ///
        /// Without a drain path the bounded per-task buffer fills across epochs
        /// and the task permanently rejects new commitments with
        /// `TooManyVerifiedCommitments`. Permissionless once the retention
        /// window has elapsed (`before_epoch + PruneRetentionEpochs <=
        /// task.epoch`); Root may prune earlier in emergencies.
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
            let removed = VerifiedCommitments::<T>::mutate(task_id, |entries| {
                let before = entries.len();
                entries.retain(|commitment| commitment.epoch >= before_epoch);
                (before - entries.len()) as u32
            });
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
        /// `commitment` = `audit_vote_commitment(voter, audit_key, passed,
        /// score_bps, evidence_hash, nonce)`. Plaintext sequential voting let
        /// a later voter copy an earlier one, so the ceil(2c/3) threshold
        /// assumed an independence it did not have.
        #[pallet::call_index(8)]
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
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
                Self::is_audit_voter(&key, &voter),
                Error::<T>::NotCommitteeMember
            );
            ensure!(
                !AuditVoteCommits::<T>::contains_key(key, &voter),
                Error::<T>::DuplicateAuditVote
            );
            let deadline = AuditVoteDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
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
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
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
            let committed =
                AuditVoteCommits::<T>::get(key, &voter).ok_or(Error::<T>::AuditVoteNotCommitted)?;
            let expected = super::audit_vote_commitment(
                &voter,
                &key,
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
        /// same (post-audit public) material, and whichever side is wrong
        /// loses bond.
        ///
        /// The challenger must be a BONDED VERIFIER; its bond is the stake.
        /// A challenge asserts the OPPOSITE of the settled verdict, so it
        /// takes no verdict argument — there is nothing else it could mean.
        #[pallet::call_index(11)]
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
        pub fn challenge_audit_verdict(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            let challenger = ensure_signed(origin)?;
            ensure!(
                flchain_task_registry::VerifierBonds::<T>::contains_key(&challenger),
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

            let challenge = super::challenge_key(&key);
            // A LARGER committee than the original — the point is to make
            // the second opinion harder to capture than the first.
            let drawn =
                Self::draw_challenge_committee(challenge, task_id, &worker, epoch, shard_index);
            ensure!(drawn, Error::<T>::ChallengeCommitteeUnavailable);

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
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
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
            let committee = AuditCommittees::<T>::get(challenge).unwrap_or_default();
            let members = if committee.is_empty() {
                T::AuditCommittee::member_count().max(1)
            } else {
                committee.len() as u32
            };
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let pass_votes = reveals.iter().filter(|(_, p, _)| *p).count() as u32;
            let fail_votes = reveals.len() as u32 - pass_votes;
            let second_verdict = if pass_votes >= threshold {
                Some(true)
            } else if fail_votes >= threshold {
                Some(false)
            } else {
                None
            };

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
            }

            let _ = AuditVoteCommits::<T>::clear_prefix(challenge, T::MaxAuditVotes::get(), None);
            AuditVoteReveals::<T>::remove(challenge);
            AuditVoteDeadlines::<T>::remove(challenge);
            AuditCommittees::<T>::remove(challenge);
            AuditChallenges::<T>::remove(key);
            SettledAuditVotes::<T>::remove(key);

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
        #[pallet::weight(<T as Config>::WeightInfo::resolve_audit())]
        // HIGH-1: slashes non-revealers and clears the live vote/committee
        // maps BEFORE the fallible `finalize_audit`. Transactional rollback
        // ensures a finalize_audit error (pending audit already resolved, or a
        // full audit-results buffer) does not strand the cleared state or the
        // already-applied slashes.
        #[frame_support::transactional]
        pub fn close_audit_vote(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let key = super::audit_key(task_id, &worker, epoch, shard_index);
            let deadline = AuditVoteDeadlines::<T>::get(key).ok_or(Error::<T>::AuditNotFound)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= deadline,
                Error::<T>::AuditVoteOpen
            );

            let reveals = AuditVoteReveals::<T>::get(key);
            let committee = AuditCommittees::<T>::get(key).unwrap_or_default();
            // Slash commit-but-never-reveal.
            for (voter, commitment) in AuditVoteCommits::<T>::iter_prefix(key) {
                let _ = commitment;
                if !reveals.iter().any(|(revealed, _, _)| revealed == &voter) {
                    flchain_task_registry::Pallet::<T>::slash_verifier_bond(
                        &voter,
                        T::MissedRevealSlashBps::get(),
                    );
                }
            }

            let members = if committee.is_empty() {
                T::AuditCommittee::member_count().max(1)
            } else {
                committee.len() as u32
            };
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let pass_votes = reveals.iter().filter(|(_, p, _)| *p).count() as u32;
            let fail_votes = reveals.len() as u32 - pass_votes;
            let verdict = if pass_votes >= threshold {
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
            }
            let _ = AuditVoteCommits::<T>::clear_prefix(key, T::MaxAuditVotes::get(), None);
            AuditVoteReveals::<T>::remove(key);
            AuditVoteDeadlines::<T>::remove(key);
            AuditCommittees::<T>::remove(key);
            // P2b: the pinned beacon dies with the audit it selected steps
            // for — it is round-scoped entropy, not a durable record.
            AuditBeacons::<T>::remove(key);

            match verdict {
                Some(final_passed) => {
                    let (score_sum, score_count) = reveals
                        .iter()
                        .filter(|(_, p, _)| *p == final_passed)
                        .fold((0u64, 0u64), |(sum, count), (_, _, score)| {
                            (sum + *score as u64, count + 1)
                        });
                    let audit_score_bps = (score_sum / score_count.max(1)) as u16;
                    Self::finalize_audit(
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        final_passed,
                        audit_score_bps,
                    )
                }
                None => {
                    InconclusiveAudits::<T>::mutate(|count| *count = count.saturating_add(1));
                    // An inconclusive audit is terminal, not retryable: the
                    // deadline and committee are already gone and no path
                    // re-draws them. Leaving the request in `PendingAudits`
                    // would permanently consume one of the task's bounded
                    // audit slots until later audits start being dropped.
                    PendingAudits::<T>::mutate(task_id, |entries| {
                        entries.retain(|entry| {
                            entry.worker != worker
                                || entry.epoch != epoch
                                || entry.shard_index != shard_index
                        });
                    });
                    Self::deposit_event(Event::AuditInconclusive {
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        revealed,
                    });
                    Ok(())
                }
            }
        }

        #[pallet::call_index(7)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_audit_results(
            T::MaxVerifiedCommitmentsPerTask::get()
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
    }

    impl<T: Config> Pallet<T> {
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
                before_epoch.saturating_add(T::PruneRetentionEpochs::get()) <= task.epoch,
                Error::<T>::RetentionNotElapsed
            );
            Ok(())
        }

        /// Record a committee-decided audit verdict: drop the pending audit,
        /// append the result, and notify the rewards observer.
        fn finalize_audit(
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            epoch: u32,
            shard_index: u16,
            passed: bool,
            audit_score_bps: u16,
        ) -> DispatchResult {
            let resolved_at = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
            PendingAudits::<T>::try_mutate(task_id, |entries| -> DispatchResult {
                let index = entries
                    .iter()
                    .position(|entry| {
                        entry.worker == worker
                            && entry.epoch == epoch
                            && entry.shard_index == shard_index
                    })
                    .ok_or(Error::<T>::AuditNotFound)?;
                let _ = entries.remove(index);
                Ok(())
            })?;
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
                VerificationError::InvalidPublicParams => Error::<T>::InvalidPublicParams,
                VerificationError::InvalidBigUintEncoding => Error::<T>::InvalidBigUintEncoding,
                VerificationError::ModelMismatch => Error::<T>::ModelMismatch,
                VerificationError::VerificationProfileMismatch => {
                    Error::<T>::VerificationProfileMismatch
                }
                VerificationError::SketchMetadataMissing => Error::<T>::SketchMetadataMissing,
                VerificationError::SketchMetadataInvalid => Error::<T>::SketchMetadataInvalid,
                VerificationError::ParamsIdMismatch => Error::<T>::ParamsIdMismatch,
                VerificationError::CeremonyBindingInvalid => Error::<T>::CeremonyBindingInvalid,
                VerificationError::DpPolicyInvalid => Error::<T>::DpPolicyInvalid,
                VerificationError::VectorMetaInvalid => Error::<T>::VectorMetaInvalid,
                VerificationError::TranscriptMetaInvalid => Error::<T>::TranscriptMetaInvalid,
                VerificationError::TranscriptMetaMissing => Error::<T>::TranscriptMetaMissing,
                VerificationError::EpochMismatch => Error::<T>::EpochMismatch,
                VerificationError::InsufficientSteps => Error::<T>::InsufficientSteps,
                VerificationError::ExcessiveSteps => Error::<T>::ExcessiveSteps,
                VerificationError::UnknownShard => Error::<T>::UnknownShard,
                VerificationError::RangeProofMismatch => Error::<T>::RangeProofMismatch,
                VerificationError::RangeProofInvalid => Error::<T>::RangeProofInvalid,
                VerificationError::ModProofMismatch => Error::<T>::ModProofMismatch,
                VerificationError::ModProofInvalid => Error::<T>::ModProofInvalid,
                VerificationError::PublicValueOutOfRange => Error::<T>::PublicValueOutOfRange,
                VerificationError::DpAttestationInvalid => Error::<T>::DpAttestationInvalid,
                VerificationError::DpSigmaTooLow => Error::<T>::DpSigmaTooLow,
                VerificationError::DpSigmaTooHigh => Error::<T>::DpSigmaTooHigh,
                VerificationError::InvalidNumSamples => Error::<T>::InvalidNumSamples,
                VerificationError::WorkerNotRegistered => Error::<T>::WorkerRecordMissing,
                VerificationError::StatisticalAnomaly => Error::<T>::StatisticalAnomaly,
                VerificationError::VrfKeyMissing => Error::<T>::VrfKeyMissing,
                VerificationError::VrfProofInvalid => Error::<T>::VrfProofInvalid,
            }
        }

        /// V2 commitment bindings for `(task, epoch)` (M3): one entry per
        /// verified `V2Sketch` commitment —
        /// `(worker, shard_index, update_root, Some(vector_len) if V2.1)`.
        /// Consumed by the aggregation pallet's opening verification through
        /// the runtime-wired `V2CommitmentProvider` adapter.
        pub fn v2_commitment_bindings(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
        ) -> Vec<(T::AccountId, u16, [u8; 32], Option<u32>)> {
            VerifiedCommitments::<T>::get(task_id)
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
                    )
                })
                .collect()
        }

        fn epoch_round_time_ms(epoch: u32) -> Option<u64> {
            let (min_block, max_block) = EpochSubmissionRange::<T>::get(epoch)?;
            let span_blocks = max_block.saturating_sub(min_block).saturating_add(1);
            let observed = span_blocks.saturating_mul(T::BlockTimeMs::get());
            let target = T::TargetRoundTimeMs::get();
            if target == 0 {
                return Some(observed);
            }
            // HIGH-2: `EpochSubmissionRange` spans the FIRST to LAST submission
            // of an epoch, so a single worker (or a sybil cluster) that submits
            // at the epoch's very first and very last blocks can stretch the
            // measured span far beyond the real training time — and since a
            // round almost always spans more than the 30s target, the unclamped
            // value would sit at the floor of the difficulty range in practice.
            // Clamp the observed span to within the same order of magnitude as
            // the target so difficulty reacts to genuine round-time signal, not
            // to how wide a submission window an adversary can create. The
            // ±25% per-epoch clamp in `adjust_difficulty` still governs the
            // single-step move; this bounds how far an extreme span can push k.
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

        fn resolve_audit_selections(resolve_at: u64) {
            let selections = PendingAuditSelections::<T>::take(resolve_at);
            if selections.is_empty() {
                return;
            }

            let entropy = Self::audit_entropy();

            for selection in selections {
                let audit_output = derive_delayed_audit_output(&selection, &entropy);
                let audit_score = evaluate(&audit_output);
                if audit_score <= T::AuditProbability::get() {
                    Self::schedule_audit(
                        selection.task_id,
                        &selection.worker,
                        selection.epoch,
                        selection.shard_index,
                        audit_score.deconstruct(),
                        selection.submitted_at,
                    );
                }
                // P1: every PENDING audit for this submission gets its
                // committee drawn in the SAME pass — including a FORCED
                // (no-baseline) audit that the VRF did not also select, which
                // was queued back at submission time and would otherwise
                // never acquire one.
                //
                // Drawing here rather than lazily at the first vote means the
                // delayed beacon picks the committee, never a voter, and it
                // closes the window in which a forced audit could resolve
                // before its committee existed.
                let pending = PendingAudits::<T>::get(selection.task_id)
                    .iter()
                    .any(|entry| {
                        entry.worker == selection.worker
                            && entry.epoch == selection.epoch
                            && entry.shard_index == selection.shard_index
                    });
                if pending {
                    // P2b: pin the delayed beacon BEFORE the committee is
                    // drawn, so the step indices exist for every audit that
                    // acquires one. `AuditEntropy` keeps moving, so a
                    // verifier recomputing this later would derive different
                    // steps than the worker revealed against.
                    let key = super::audit_key(
                        selection.task_id,
                        &selection.worker,
                        selection.epoch,
                        selection.shard_index,
                    );
                    AuditBeacons::<T>::insert(key, (audit_output, selection.num_leaves));
                    Self::draw_audit_committee(
                        selection.task_id,
                        &selection.worker,
                        selection.epoch,
                        selection.shard_index,
                    );
                }
            }
        }

        /// S4: sweep every `(task, shard)` cohort of a finished epoch, then
        /// drain the epoch's index.
        ///
        /// Draining is not just hygiene: `CohortState` is keyed by epoch, so
        /// without it the map grows without bound for the life of the chain.
        pub fn sweep_all_cohorts(epoch: u32) {
            let keys: Vec<(flchain_task_registry::TaskId, u16)> = CohortState::<T>::iter_keys()
                .filter(|(_, key_epoch, _)| *key_epoch == epoch)
                .map(|(task_id, _, shard_index)| (task_id, shard_index))
                .collect();
            for (task_id, shard_index) in keys {
                Self::sweep_cohort_anomalies(task_id, epoch, shard_index);
                CohortState::<T>::remove((task_id, epoch, shard_index));
            }
        }

        /// S4: re-score a COMPLETE cohort and flag anyone the submit-time
        /// check could not have caught.
        ///
        /// This exists because the submit-time check is inherently
        /// order-dependent: the first `MinCohortSize` submitters of a shard
        /// see too few peers to be scored, so an adversary that submits
        /// early escapes it entirely. Running once over the finished cohort
        /// closes that, and is the only reason the submit-time check is
        /// sound to deploy at all.
        ///
        /// Still flag-only. Audits are scheduled best-effort — a full buffer
        /// drops the request with an event rather than aborting, since this
        /// runs in a hook where there is no caller to return an error to.
        pub fn sweep_cohort_anomalies(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            shard_index: u16,
        ) -> u32 {
            let cohort = CohortState::<T>::get((task_id, epoch, shard_index));
            let norms: Vec<u128> = cohort.iter().map(|(_, norm)| *norm).collect();
            let mut flagged = 0u32;
            let block = frame_system::Pallet::<T>::block_number()
                .try_into()
                .unwrap_or(0u64);
            for (worker, norm) in cohort.iter() {
                if !crate::verification::cohort_should_audit(
                    &norms,
                    *norm,
                    T::MaxCohortZX100::get(),
                    T::CohortMadFloorBps::get(),
                    T::MinCohortSize::get(),
                ) {
                    continue;
                }
                if Self::schedule_audit(task_id, worker, epoch, shard_index, 0, block) {
                    flagged = flagged.saturating_add(1);
                }
            }
            if flagged > 0 {
                Self::deposit_event(Event::CohortAnomaliesFlagged {
                    task_id,
                    epoch,
                    shard_index,
                    flagged,
                    cohort: cohort.len() as u32,
                });
            }
            flagged
        }

        /// P2b: the transcript step indices this audit probes, or `None` if
        /// no transcript check is possible.
        ///
        /// `None` has two causes and both mean UNAUDITABLE, which the
        /// committee must score as a failure rather than a pass: the delayed
        /// beacon has not resolved (no pinned entropy), or the commitment
        /// carried no PoTT binding at all (`num_leaves == 0`).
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
        /// Returns false when the pool cannot supply a committee strictly
        /// larger than the original; a challenge that cannot be adjudicated
        /// is refused rather than opened and left hanging.
        pub(crate) fn draw_challenge_committee(
            challenge: [u8; 32],
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> bool {
            if AuditCommittees::<T>::contains_key(challenge) {
                return true;
            }
            let audit = super::audit_key(task_id, worker, epoch, shard_index);
            let original: Vec<T::AccountId> = SettledAuditVotes::<T>::get(audit)
                .map(|(_, votes, _)| votes.iter().map(|(voter, _)| voter.clone()).collect())
                .unwrap_or_default();

            let pool = flchain_task_registry::VerifierList::<T>::get();
            let mut candidates: Vec<T::AccountId> = pool
                .into_inner()
                .into_iter()
                // Exclude the audited worker AND everyone who already voted:
                // asking the original committee to review itself is not
                // accountability.
                .filter(|account| account != worker && !original.contains(account))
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
            if candidates.len() < target {
                Self::deposit_event(Event::AuditCommitteeUnavailable {
                    task_id,
                    worker: worker.clone(),
                    epoch,
                    shard_index,
                    pool_size: candidates.len() as u32,
                });
                return false;
            }

            let entropy = Self::audit_entropy();
            let mut members: BoundedVec<T::AccountId, T::MaxAuditVotes> = Default::default();
            let mut cursor = 0u32;
            while members.len() < target && !candidates.is_empty() {
                let draw = (
                    b"FLCHAIN-AUDIT-CHALLENGE-COMMITTEE-V1".as_slice(),
                    challenge,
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
            if members.is_empty() {
                return false;
            }
            AuditCommittees::<T>::insert(challenge, members);
            AuditVoteDeadlines::<T>::insert(
                challenge,
                frame_system::Pallet::<T>::block_number()
                    .saturating_add(T::AuditVoteDeadlineBlocks::get().into()),
            );
            true
        }

        pub(crate) fn draw_audit_committee(
            task_id: flchain_task_registry::TaskId,
            worker: &T::AccountId,
            epoch: u32,
            shard_index: u16,
        ) -> bool {
            let key = super::audit_key(task_id, worker, epoch, shard_index);
            if AuditCommittees::<T>::contains_key(key) {
                return true;
            }
            let pool = flchain_task_registry::VerifierList::<T>::get();
            let target = T::MaxAuditCommittee::get().max(1) as usize;
            let minimum = T::MinAuditCommitteeSize::get().max(1);

            // Latch: the moment the pool is big enough, the fallback is gone.
            if pool.len() as u32 >= minimum {
                DelegateFallbackClosed::<T>::put(true);
            }

            let mut members: BoundedVec<T::AccountId, T::MaxAuditVotes> = Default::default();
            if pool.len() as u32 >= minimum {
                // Deterministic sample without replacement, seeded by the
                // delayed beacon so no single author picks the committee.
                let entropy = Self::audit_entropy();
                let mut candidates: Vec<T::AccountId> = pool.into_inner();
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
                    // The audited worker never sits on its own committee.
                    if &member != worker && members.try_push(member).is_err() {
                        break;
                    }
                    cursor = cursor.saturating_add(1);
                }
            } else if !DelegateFallbackClosed::<T>::get() {
                // Bootstrap only: fall back to the delegate committee. Members
                // are not enumerable through the provider, so the legacy
                // `is_member` path stays in force for this audit — an EMPTY
                // committee entry marks exactly that.
                AuditCommittees::<T>::insert(key, members);
                AuditVoteDeadlines::<T>::insert(
                    key,
                    frame_system::Pallet::<T>::block_number()
                        .saturating_add(T::AuditVoteDeadlineBlocks::get().into()),
                );
                return true;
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

            let size = members.len() as u32;
            AuditCommittees::<T>::insert(key, members);
            AuditVoteDeadlines::<T>::insert(
                key,
                frame_system::Pallet::<T>::block_number()
                    .saturating_add(T::AuditVoteDeadlineBlocks::get().into()),
            );
            Self::deposit_event(Event::AuditCommitteeDrawn {
                task_id,
                worker: worker.clone(),
                epoch,
                shard_index,
                size,
            });
            true
        }

        /// Whether `who` may vote on this audit: a drawn committee member,
        /// or — during the bootstrap, marked by an EMPTY committee entry —
        /// a delegate under the legacy provider.
        pub(crate) fn is_audit_voter(key: &[u8; 32], who: &T::AccountId) -> bool {
            match AuditCommittees::<T>::get(key) {
                Some(members) if !members.is_empty() => members.contains(who),
                Some(_) => T::AuditCommittee::is_member(who),
                None => false,
            }
        }

        /// Queue an audit for `(task, worker, epoch, shard)`, best-effort.
        ///
        /// The single scheduling path for BOTH the forced (no-baseline)
        /// audit at submission and the delayed VRF selection. Returns whether
        /// the audit is now pending.
        ///
        /// * **Deduplicates** — a commitment can be both force-audited and
        ///   VRF-selected; queueing it twice let `finalize_audit` resolve the
        ///   same audit twice and double-count the worker's pass/fail
        ///   tallies.
        /// * **Never errors** — a full per-task buffer must not reject an
        ///   otherwise valid commitment. It used to `?`, so one task's
        ///   undrained audit queue rejected honest submissions outright.
        /// * **Never silent** — a dropped audit emits `AuditDropped`, so a
        ///   task whose effective audit rate has fallen to zero is visible.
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

        pub(crate) fn adjust_epoch_difficulty(epoch: u32) {
            let Some(observed_round_time_ms) = Self::epoch_round_time_ms(epoch) else {
                return;
            };
            // The per-epoch submission range has now been consumed; clear it so
            // EpochSubmissionRange does not grow without bound over the chain's
            // lifetime.
            EpochSubmissionRange::<T>::remove(epoch);

            let previous_k = CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get());
            let new_k = super::adjust_difficulty(
                previous_k,
                observed_round_time_ms,
                T::TargetRoundTimeMs::get(),
                T::MinTrainSteps::get(),
                T::MaxTrainSteps::get(),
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

impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(epoch: u32) {
        let prev_epoch = epoch.saturating_sub(1);
        if prev_epoch == 0 {
            return;
        }
        pallet::Pallet::<T>::adjust_epoch_difficulty(prev_epoch);
        // S4: the epoch that just ended has a COMPLETE cohort, so sweep it
        // for the outliers the submit-time check structurally could not
        // catch — the first few submitters of each shard, who saw too small
        // a cohort to be scored.
        pallet::Pallet::<T>::sweep_all_cohorts(prev_epoch);
    }
}
