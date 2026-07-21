//! # FLChain aggregation pallet (M2: on-chain round state machine)
//!
//! Moves the aggregation-round lifecycle from the aggregator's Python memory
//! onto the chain. Each V2 (sketch-profile) task runs an explicit per-round
//! state machine with per-phase deadlines, a permissionless timeout crank,
//! deterministic leader election over the bonded-aggregator registry, and
//! bounded, non-overwriting attempt history.
//!
//! Design decisions (see docs/COMPAT.md for the interface deltas):
//!
//! * **Bond custody stays in task-registry.** `AggregatorBonds` /
//!   `AggregatorList` / `bond_aggregator` (and the `AGGREGATOR_RESERVE_ID`
//!   named reserve) remain in `flchain-task-registry`: the rewards pallet
//!   reads `flchain_task_registry::AggregatorBonds` for its bonded-aggregator
//!   gate and its mock implements the task-registry `Config`, so moving the
//!   bonds wholesale would ripple through a crate this milestone must not
//!   touch. This pallet consumes them through the
//!   `flchain_task_registry::Config` supertrait — the same pattern fl-pow
//!   already uses for task data.
//! * **Round anchoring migrated here.** `RoundRecords`, `RoundLeaderRotation`,
//!   `TaskEpochStartedAt`, `record_round`, `rotate_aggregator` and
//!   `selected_aggregator` were DELETED from task-registry (testnet reset, no
//!   storage migration). `record_round` is superseded by `propose_aggregate`
//!   and `finalize_unattested`; `rotate_aggregator` is superseded by the
//!   timeout crank (`crank_round`), which bumps `attempt` and thereby rotates
//!   the leader deterministically.
//! * **Round cadence** is a per-task storage value (`RoundInterval`,
//!   settable by the task creator or Root, defaulting to
//!   `Config::DefaultRoundIntervalBlocks`) instead of a new `SketchConfig`
//!   field: extending `SketchConfig` would change the SCALE layout of every
//!   existing V2 task-creation call (Rust + Python encoders), while a new
//!   OptionQuery map is purely additive.
//! * **V1 tasks keep the old path** (fl-pow `advance_task_epoch`); rounds
//!   here exist only for `VerificationProfile::V2Sketch` tasks. For V2 tasks
//!   a `Finalized` round drives `advance_task_epoch_unchecked` directly.

#![cfg_attr(not(feature = "std"), no_std)]
// FRAME generics make some closure return types inherently verbose.
#![allow(clippy::type_complexity)]

#[cfg(test)]
mod tests;

pub mod binding;
pub mod weights;
pub use weights::WeightInfo;
mod types;

pub use binding::{
    AGGREGATE_SKETCH_DOMAIN, COORDINATE_DOMAIN, OPENING_SEED_DOMAIN, SignedCoordinate,
    aggregate_sketch_hash, coordinate_leaf_payload, derive_opening_seed, derive_signed_coordinates,
    verify_coordinate_opening,
};
pub use pallet::*;
pub use types::{
    AggregateProposalData, AggregatorSlashReason, AttemptRecordData, CoordinateOpeningData,
    OpeningRecordData, PROPOSAL_BINDING_DOMAIN, RECEIPT_DOMAIN, RECEIPT_SCOPE_CHUNK,
    RECEIPT_SCOPE_OPENING, ROUND_CONTEXT_DOMAIN, RoundChallengeEvidence, RoundContext, RoundId,
    RoundOutcomeData, RoundPhase, RoundStateData,
};

use frame_support::BoundedVec;

/// One task-epoch V2 commitment binding as seen by this pallet, provided by
/// the fl-pow pallet through the runtime (no crate dependency in either
/// direction — same pattern as `flchain_rewards::RoundFinalizedProvider`).
#[derive(Clone, PartialEq, Eq, sp_runtime::RuntimeDebug)]
pub struct V2CommitmentInfo<AccountId> {
    pub worker: AccountId,
    pub shard_index: u16,
    /// Salted coordinate Merkle root the worker committed on-chain.
    pub update_root: [u8; 32],
    /// Committed vector length from the V2.1 metadata; `None` for legacy
    /// V2.0 commitments (no vector metadata — openings cannot be verified
    /// on-chain, the round falls back to the bonded-aggregator
    /// `record_epoch_sketch_status` path).
    pub vector_len: Option<u32>,
}

/// Source of verified V2 gradient commitments for a `(task, epoch)`. Wired
/// to the fl-pow pallet's `VerifiedCommitments` in the runtime.
pub trait V2CommitmentProvider<AccountId> {
    fn verified_v2_commitments(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
    ) -> sp_std::vec::Vec<V2CommitmentInfo<AccountId>>;
}

impl<AccountId> V2CommitmentProvider<AccountId> for () {
    fn verified_v2_commitments(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
    ) -> sp_std::vec::Vec<V2CommitmentInfo<AccountId>> {
        sp_std::vec::Vec::new()
    }
}

/// Sink for on-chain sketch-verification outcomes (M3): when a V2.1 round's
/// openings all verified and the leader's aggregate sketch matched the
/// on-chain sum, every participant's epoch sketch status becomes `Verified`.
/// Wired to `flchain_rewards::Pallet::note_epoch_sketch_verified` in the
/// runtime; replaces the bonded-aggregator `record_epoch_sketch_status`
/// write-path for V2.1 rounds.
pub trait SketchStatusNotifier<AccountId> {
    fn note_sketch_verified(epoch: u32, worker: &AccountId);
}

impl<AccountId> SketchStatusNotifier<AccountId> for () {
    fn note_sketch_verified(_epoch: u32, _worker: &AccountId) {}
}

/// Source of the round-attestation committee (M4): the active DPoS delegate
/// set doubles as the verifier committee during early testnets, mirroring
/// fl-pow's `AuditCommitteeProvider` (wired in the runtime; no crate
/// dependency in either direction).
pub trait AttestationCommitteeProvider<AccountId> {
    fn is_member(who: &AccountId) -> bool;
    fn member_count() -> u32;
}

impl<AccountId> AttestationCommitteeProvider<AccountId> for () {
    fn is_member(_who: &AccountId) -> bool {
        false
    }
    fn member_count() -> u32 {
        0
    }
}

/// Detached sr25519 signature verification for M4 challenge evidence
/// (conflicting proposals, submission receipts). Abstracted behind a trait
/// so pallet mocks with non-crypto `AccountId`s can inject a deterministic
/// verifier; the runtime wires real `sp_io::crypto::sr25519_verify` against
/// the `AccountId32` public key.
pub trait LeaderSignatureVerifier<AccountId> {
    fn verify(signer: &AccountId, message: &[u8; 32], signature: &[u8; 64]) -> bool;
}

impl<AccountId> LeaderSignatureVerifier<AccountId> for () {
    fn verify(_signer: &AccountId, _message: &[u8; 32], _signature: &[u8; 64]) -> bool {
        false
    }
}

/// Checkpoint-CID bound, shared with task-registry so existing off-chain CID
/// producers keep working unchanged.
pub type CidOf<T> = BoundedVec<u8, <T as flchain_task_registry::Config>::MaxCheckpointCidLen>;
pub type RoundStateOf<T> = RoundStateData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
    CidOf<T>,
>;
pub type AttemptRecordOf<T> = AttemptRecordData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
>;
pub type RoundOutcomeOf<T> = RoundOutcomeData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
    CidOf<T>,
>;
pub type AggregateProposalOf<T> = AggregateProposalData<CidOf<T>>;
pub type CoordinateOpeningOf<T> = CoordinateOpeningData<
    BoundedVec<u8, <T as pallet::Config>::MaxOpeningSaltBytes>,
    BoundedVec<[u8; 32], <T as pallet::Config>::MaxOpeningProofDepth>,
>;
pub type OpeningRecordOf<T> =
    OpeningRecordData<BoundedVec<i128, <T as pallet::Config>::MaxOpenedCoords>>;

#[frame_support::pallet]
pub mod pallet {
    use codec::Encode;
    use flchain_task_registry::{TaskId, TaskStatus, VerificationProfile};
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;

    use crate::weights::WeightInfo;
    use sp_runtime::traits::{SaturatedConversion, Saturating, Zero};
    use sp_std::vec::Vec;

    use super::{
        AggregateProposalOf, AttemptRecordOf, AttestationCommitteeProvider, CidOf,
        CoordinateOpeningOf, LeaderSignatureVerifier, OpeningRecordOf, RoundContext, RoundId,
        RoundOutcomeOf, RoundPhase, RoundStateData, RoundStateOf, SketchStatusNotifier,
        V2CommitmentInfo, V2CommitmentProvider, binding,
    };
    use crate::types::{
        AggregatorSlashReason, PROPOSAL_BINDING_DOMAIN, RECEIPT_DOMAIN, RECEIPT_SCOPE_CHUNK,
        RECEIPT_SCOPE_OPENING, RoundChallengeEvidence,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        /// FL application-protocol version (the runtime's
        /// `FL_PROTOCOL_VERSION`), bound into every `RoundContext`.
        #[pallet::constant]
        type FlProtocolVersion: Get<u32>;

        /// Maximum attempts per round before the round is `Closed`. Also the
        /// bound of the per-round attempt-history vector.
        #[pallet::constant]
        type MaxAttemptsPerRound: Get<u32>;

        /// Blocks a round attempt gets in each live phase before the
        /// permissionless crank may time it out. Every successful phase
        /// transition resets the deadline to `now + PhaseTimeoutBlocks`.
        #[pallet::constant]
        type PhaseTimeoutBlocks: Get<u32>;

        /// Default `target_round_interval_blocks` between one round reaching
        /// a terminal phase and the next round opening, when the task has no
        /// per-task override in [`RoundInterval`].
        #[pallet::constant]
        type DefaultRoundIntervalBlocks: Get<u32>;

        /// Rounds that must pass beyond a terminal round before its outcome
        /// and attempt history may be pruned permissionlessly.
        #[pallet::constant]
        type RetentionRounds: Get<u32>;

        /// Finality lag (in blocks) of the block hash that seeds round
        /// randomness (M7, closes the M2 TODO). `finalize_seed` derives its
        /// entropy from the hash of the block `SeedFinalityLagBlocks` below
        /// the current head instead of the freshest hashes: with GRANDPA
        /// running, a block that many slots deep is virtually always final,
        /// so the entropy block can no longer be replaced by a short reorg
        /// and the head author cannot choose it in the same breath as
        /// including the `finalize_seed` extrinsic.
        ///
        /// Residual trust (documented honestly): the runtime has no on-chain
        /// view of the GRANDPA-finalized head, so this is a heuristic depth,
        /// not a finality proof — `lag` consecutive colluding block authors
        /// (or a >lag-deep reorg while finality is stalled) can still grind
        /// the seed. Must stay well under the runtime's `BlockHashCount`.
        /// Treated as at least 1.
        #[pallet::constant]
        type SeedFinalityLagBlocks: Get<u32>;

        /// Whether `finalize_unattested` is available (genesis-overridable
        /// via [`AllowUnattested`]). TEMPORARY Phase-2 bridge: Phase 4
        /// replaces it with verifier-committee attestation. Must be `false`
        /// on production chains.
        #[pallet::constant]
        type AllowUnattestedFinalize: Get<bool>;

        // === M3: V2.1 vector-commitment binding ===

        /// Upper bound on opened coordinates per worker per round
        /// (`min(sketch_dim, vector_len)` must fit). Task creation caps
        /// `sketch_dim` at task-registry's `MAX_V2_SKETCH_DIM`, which must be
        /// `<=` this bound.
        #[pallet::constant]
        type MaxOpenedCoords: Get<u32>;

        /// Upper bound on Merkle-path depth per coordinate opening
        /// (supports committed vectors of up to 2^depth coordinates).
        #[pallet::constant]
        type MaxOpeningProofDepth: Get<u32>;

        /// Upper bound on the per-coordinate salt length in bytes.
        #[pallet::constant]
        type MaxOpeningSaltBytes: Get<u32>;

        /// Upper bound on participants per round (aligned with fl-pow's
        /// `MaxVerifiedCommitmentsPerTask` in the runtime).
        #[pallet::constant]
        type MaxRoundParticipants: Get<u32>;

        /// Verified V2 commitments per `(task, epoch)` — wired to the fl-pow
        /// pallet in the runtime.
        type CommitmentSource: V2CommitmentProvider<Self::AccountId>;

        /// Receives per-worker `Verified` sketch statuses when a V2.1
        /// round's on-chain sketch check passes — wired to the rewards
        /// pallet in the runtime.
        type SketchStatus: SketchStatusNotifier<Self::AccountId>;

        // === M4: attestation quorum, challenges & slashing ===

        /// The committee whose threshold vote (`ceil(2c/3)`) attests round
        /// proposals — wired to the active DPoS delegate set in the runtime
        /// (same pattern as fl-pow's `AuditCommittee`).
        type AttestationCommittee: AttestationCommitteeProvider<Self::AccountId>;

        /// Maximum recorded attestation votes per round attempt.
        #[pallet::constant]
        type MaxAttestationVotes: Get<u32>;

        /// Verifies detached sr25519 leader signatures on challenge
        /// evidence (conflicting proposals, submission receipts).
        type LeaderSignature: LeaderSignatureVerifier<Self::AccountId>;

        /// Slash (basis points of the remaining aggregator bond) for a
        /// wrong aggregate: on-chain sketch mismatch or attestation-quorum
        /// rejection. 30% per docs/AGGREGATOR_DECENTRALIZATION.md; evicts.
        #[pallet::constant]
        type WrongAggregateSlashBps: Get<u32>;

        /// Slash for two leader-signed proposals in one round attempt.
        /// 30%; evicts.
        #[pallet::constant]
        type ConflictingProposalSlashBps: Get<u32>;

        /// Slash for a receipt-proven omission of a worker from the frozen
        /// participant set. 20%.
        #[pallet::constant]
        type SelectiveOmissionSlashBps: Get<u32>;

        /// Slash per timed-out (withheld) attempt, including an attestation
        /// deadline passing without quorum. 2% per occurrence (escalates by
        /// accumulation).
        #[pallet::constant]
        type WithholdingSlashBps: Get<u32>;

        /// Extrinsic weights (hand-tuned conservative bounds today;
        /// benchmark-generated on target hardware later — see
        /// `weights.rs` and `docs/BENCHMARKING.md`).
        type WeightInfo: crate::weights::WeightInfo;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    /// Live (or most recent terminal) round state per task.
    #[pallet::storage]
    #[pallet::getter(fn rounds)]
    pub type Rounds<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, RoundStateOf<T>>;

    /// Failed attempts of each round, preserved (never overwritten) and
    /// bounded by `MaxAttemptsPerRound`.
    #[pallet::storage]
    #[pallet::getter(fn attempt_history)]
    pub type AttemptHistory<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        RoundId,
        BoundedVec<AttemptRecordOf<T>, T::MaxAttemptsPerRound>,
        ValueQuery,
    >;

    /// Terminal record per round (`Finalized`/`Settled` with the winning
    /// proposal, or `Closed`). Pruned permissionlessly after the retention
    /// window.
    #[pallet::storage]
    #[pallet::getter(fn round_outcomes)]
    pub type RoundOutcomes<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, RoundId, RoundOutcomeOf<T>>;

    /// Canonical checkpoint pointer per task: (round that produced it, CID).
    /// Updated ONLY when a round reaches `Finalized`.
    #[pallet::storage]
    #[pallet::getter(fn canonical_checkpoint)]
    pub type CanonicalCheckpoint<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, (RoundId, CidOf<T>)>;

    /// Task-epoch → finalized-round index: `(task_id, epoch) -> round_id`
    /// where `epoch` is the task training epoch the round aggregated (i.e.
    /// `task.epoch` at finalize time; the finalize advanced the task into
    /// `epoch + 1`). Written ONLY on `Finalized`; consumed by the rewards
    /// pallet's `RoundFinalizedProvider` settlement gate; removed when the
    /// producing round is pruned.
    #[pallet::storage]
    #[pallet::getter(fn finalized_epoch_rounds)]
    pub type FinalizedEpochRounds<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, u32, RoundId>;

    /// Verified V2.1 coordinate openings for the task's CURRENT round
    /// attempt, per worker. Written by `submit_openings` (which verifies the
    /// Merkle paths against the worker's committed `update_root` before
    /// storing anything); cleared whenever a new attempt or round opens.
    #[pallet::storage]
    #[pallet::getter(fn round_openings)]
    pub type RoundOpenings<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        T::AccountId,
        OpeningRecordOf<T>,
    >;

    /// Participant set frozen at `close_openings` (workers whose openings
    /// verified; dropped workers excluded) for the task's current round
    /// attempt. The on-chain sketch-consistency check in `propose_aggregate`
    /// sums exactly these workers' contributions.
    #[pallet::storage]
    #[pallet::getter(fn round_participants)]
    pub type RoundParticipants<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        TaskId,
        BoundedVec<T::AccountId, T::MaxRoundParticipants>,
        OptionQuery,
    >;

    /// Attestation votes for the task's CURRENT round attempt (M4): each
    /// committee member's `(voter, approve)` pair, bound to the attempt's
    /// canonical proposal binding hash at vote time. Cleared whenever a new
    /// attempt or round opens and when the vote resolves.
    #[pallet::storage]
    #[pallet::getter(fn attestation_votes)]
    pub type AttestationVotes<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        TaskId,
        BoundedVec<(T::AccountId, bool), T::MaxAttestationVotes>,
        ValueQuery,
    >;

    /// One accepted conflicting-proposal challenge per round attempt
    /// (double-jeopardy guard): `(round_id, attempt)` of the last accepted
    /// conflict claim for the task.
    #[pallet::storage]
    pub type ConflictClaims<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, (RoundId, u32), OptionQuery>;

    /// One accepted selective-omission challenge per (worker, round attempt)
    /// (double-jeopardy guard): `(round_id, attempt)` of the last accepted
    /// omission claim for that worker on the task.
    #[pallet::storage]
    pub type OmissionClaims<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        T::AccountId,
        (RoundId, u32),
        OptionQuery,
    >;

    /// Per-task round cadence override (`target_round_interval_blocks`).
    /// Absent ⇒ `Config::DefaultRoundIntervalBlocks`.
    #[pallet::storage]
    #[pallet::getter(fn round_interval)]
    pub type RoundInterval<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, u32, OptionQuery>;

    /// Committee loss-delta reports per (task, round) — spec 14: bounded
    /// `(reporter, loss_delta_milli)` list from `report_round_loss`. The
    /// MEDIAN of the reports is what lands in the round outcome. Cleared
    /// when a new attempt of the round opens (the reports bind to the
    /// attempt's proposed checkpoint) and by `prune_round`.
    #[pallet::storage]
    #[pallet::getter(fn round_loss_reports)]
    pub type RoundLossReports<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        RoundId,
        BoundedVec<(T::AccountId, i32), T::MaxAttestationVotes>,
        ValueQuery,
    >;

    /// The validation-set hash the round's loss reports are bound to,
    /// fixed by the FIRST accepted report (spec 14). Later reports must
    /// match or are rejected (`ValidationSetMismatch`) — the median is only
    /// meaningful over one pinned validation set.
    #[pallet::storage]
    pub type RoundLossValidationSet<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        RoundId,
        [u8; 32],
        OptionQuery,
    >;

    #[pallet::type_value]
    pub fn DefaultAllowUnattested<T: Config>() -> bool {
        T::AllowUnattestedFinalize::get()
    }

    /// Whether this chain accepts `finalize_unattested`. Genesis-configurable
    /// (dev/local chains set `true`) so one runtime binary can serve both a
    /// permissive devnet and a strict production chain — the same pattern as
    /// fl-pow's `AllowDemoParams`.
    #[pallet::storage]
    #[pallet::getter(fn allow_unattested_finalize)]
    pub type AllowUnattested<T: Config> =
        StorageValue<_, bool, ValueQuery, DefaultAllowUnattested<T>>;

    /// M8 governance emergency pause. When `true`, `crank_round` opens no new
    /// round and no new attempt (the round cadence is frozen), but already-live
    /// rounds can still be driven to `Finalized` and then `settle_round` /
    /// `prune_round` — so an in-flight round drains cleanly. Genesis-configurable
    /// (defaults `false`); toggled at runtime by Root/governance via
    /// [`Call::set_paused`]. This is the rollback-safety control: pause, roll the
    /// runtime back, then unpause.
    #[pallet::storage]
    #[pallet::getter(fn paused)]
    pub type Paused<T: Config> = StorageValue<_, bool, ValueQuery>;

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        /// Whether the chain accepts the Phase-2 `finalize_unattested`
        /// bridge. Dev/local chain specs set this `true`; production omits
        /// it so it defaults to `Config::AllowUnattestedFinalize`.
        pub allow_unattested_finalize: bool,
        /// Whether the round cadence starts paused (M8 emergency pause).
        /// Defaults `false`; almost always left unset.
        pub paused: bool,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                allow_unattested_finalize: T::AllowUnattestedFinalize::get(),
                paused: false,
                _config: Default::default(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            AllowUnattested::<T>::put(self.allow_unattested_finalize);
            Paused::<T>::put(self.paused);
        }
    }

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// A new round attempt was opened (round 1, a retry, or a follow-up
        /// round after the cadence interval).
        RoundOpened {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
            phase_deadline: BlockNumberFor<T>,
        },
        CommitsClosed {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
        },
        SeedFinalized {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            seed: [u8; 32],
        },
        AggregateProposed {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
        },
        /// The round finalized; the canonical checkpoint pointer was updated.
        RoundFinalized {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            unattested: bool,
        },
        RoundSettled {
            task_id: TaskId,
            round_id: RoundId,
        },
        /// A live attempt missed its phase deadline and was archived.
        RoundTimedOut {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            reached_phase: RoundPhase,
        },
        /// A new attempt was opened after a timeout (leader rotated).
        RoundRetrying {
            task_id: TaskId,
            round_id: RoundId,
            new_attempt: u32,
            new_leader: T::AccountId,
        },
        /// The round exhausted its attempts and closed without an aggregate.
        RoundClosed {
            task_id: TaskId,
            round_id: RoundId,
            attempts: u32,
        },
        RoundPruned {
            task_id: TaskId,
            round_id: RoundId,
        },
        RoundIntervalSet {
            task_id: TaskId,
            interval_blocks: u32,
        },
        /// The M8 governance emergency pause flag was set (`paused`) by
        /// Root/governance. While paused the round cadence is frozen (see
        /// [`Paused`]).
        PausedSet {
            paused: bool,
        },
        /// A worker's V2.1 coordinate openings verified against its
        /// committed `update_root` at the seed-derived coordinates.
        OpeningSubmitted {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            worker: T::AccountId,
            opened_coords: u32,
        },
        /// All (non-dropped) participants' openings verified; the round
        /// advanced to `OpeningsVerified` with a frozen participant set.
        RoundOpeningsVerified {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            participants: u32,
            dropped: u32,
        },
        /// The leader's `aggregate_sketch_hash` did not match the on-chain
        /// sum of the participants' opened sketch contributions. The attempt
        /// was archived as `Challenged` (objective on-chain evidence) and
        /// the round retried or closed.
        RoundChallenged {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            expected_sketch_hash: [u8; 32],
            proposed_sketch_hash: [u8; 32],
        },
        /// A committee member attested the current round proposal (M4).
        RoundAttested {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            voter: T::AccountId,
            approve: bool,
        },
        /// The attestation committee rejected the proposal by quorum; the
        /// attempt was archived as `Challenged` and the leader slashed.
        AttestationRejected {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
        },
        /// A `submit_round_challenge` was accepted: the evidence verified
        /// on-chain and the leader was slashed.
        RoundChallengeAccepted {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            challenger: T::AccountId,
            reason: AggregatorSlashReason,
        },
        /// A committee member reported a round loss delta (spec 14); the
        /// stored round-outcome value is the running MEDIAN of all reports.
        RoundLossReported {
            task_id: TaskId,
            round_id: RoundId,
            reporter: T::AccountId,
            loss_delta_milli: i32,
            median_loss_delta_milli: i32,
        },
        /// The leader's aggregator bond was slashed (amount in the
        /// task-registry `AggregatorBondSlashed` event; this one carries the
        /// protocol reason).
        LeaderSlashed {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
            reason: AggregatorSlashReason,
            slash_bps: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The task does not exist in the task registry.
        TaskNotFound,
        /// Rounds run only while the task is `Assigned`.
        TaskNotAssignable,
        /// Rounds exist only for `V2Sketch` tasks; V1 tasks keep the legacy
        /// fl-pow epoch path.
        NotSketchTask,
        /// No bonded aggregators are registered; a leader cannot be elected.
        NoAggregators,
        /// No round state exists for this task.
        RoundNotFound,
        /// The referenced round outcome does not exist.
        RoundOutcomeNotFound,
        /// The call is not valid in the round's current phase (also rejects
        /// duplicate / replayed transition extrinsics).
        PhaseMismatch,
        /// Only the current attempt's leader may drive live transitions.
        NotRoundLeader,
        /// `crank_round` was called before the current phase deadline.
        DeadlineNotReached,
        /// The next round may only open `target_round_interval_blocks` after
        /// the previous round ended.
        IntervalNotElapsed,
        /// The checkpoint content id exceeds `MaxCheckpointCidLen`.
        CheckpointCidTooLong,
        /// `finalize_unattested` is disabled on this chain
        /// (production posture; Phase 4 attestation is the real path).
        UnattestedFinalizeDisabled,
        /// Settlement requires a `Finalized` round outcome.
        RoundNotFinalized,
        /// The round outcome was already settled.
        AlreadySettled,
        /// Pruning must wait for the retention window
        /// (`round_id + RetentionRounds <= current round`).
        RetentionNotElapsed,
        /// Only `Settled` or `Closed` rounds may be pruned.
        RoundNotPrunable,
        /// The current round may not be pruned.
        RoundStillCurrent,
        /// Round interval must be at least one block.
        InvalidInterval,
        /// Only the task creator (or Root) may set the round interval.
        NotTaskOwner,
        /// Round-id counter would overflow.
        RoundOverflow,
        /// Attempt-history buffer is full (should be unreachable: the round
        /// closes when `MaxAttemptsPerRound` is reached).
        TooManyAttempts,
        /// The round has no finalized seed (internal inconsistency guard).
        SeedMissing,
        /// The caller has no verified V2 commitment for the round's epoch.
        NotRoundParticipant,
        /// The commitment carries no V2.1 vector metadata (legacy V2.0):
        /// on-chain openings are impossible; the round uses the legacy
        /// bonded-aggregator sketch-status path instead.
        LegacyCommitment,
        /// The number of submitted openings does not equal
        /// `min(sketch_dim, vector_len)`.
        OpeningCountMismatch,
        /// An opening for this worker and round attempt already verified.
        DuplicateOpening,
        /// A coordinate's Merkle path does not verify against the worker's
        /// committed `update_root` at the seed-derived index (covers wrong
        /// value, wrong salt, wrong path and wrong/foreign index).
        OpeningProofInvalid,
        /// An opened value lies outside the task's quantization range
        /// (`|value| > sketch_config.max_l2_norm_quantized`).
        OpeningValueOutOfRange,
        /// Openings within one round attempt disagree on the committed
        /// vector length.
        VectorLenMismatch,
        /// The bounded coordinate-derivation loop failed (degenerate
        /// vector_len/sketch_dim; practically unreachable for valid tasks).
        CoordinateDerivationFailed,
        /// `min(sketch_dim, vector_len)` exceeds `MaxOpenedCoords`.
        TooManyOpenedCoords,
        /// `close_openings`: a non-dropped participant has not submitted a
        /// verified opening for the current attempt.
        MissingOpening,
        /// `close_openings`: a dropped worker has a verified opening — it
        /// must be included, not censored out of the participant set.
        CannotDropOpened,
        /// `close_openings`: a dropped account is not a participant.
        UnknownDroppedWorker,
        /// `close_openings`: no participant would remain.
        NoOpeningParticipants,
        /// Participant set exceeds `MaxRoundParticipants`.
        TooManyParticipants,
        /// All of the round's commitments carry V2.1 vector metadata, so the
        /// openings path is mandatory: `propose_aggregate` from
        /// `SeedFinalized` (legacy skip) is rejected.
        OpeningsRequired,
        /// `attest_round` may only be called by current attestation-committee
        /// members.
        NotCommitteeMember,
        /// The committee member already voted on this round attempt.
        DuplicateAttestation,
        /// The vote's `proposal_hash` does not match the current attempt's
        /// canonical proposal binding hash (stale vote after a proposal swap
        /// or attempt rotation).
        ProposalHashMismatch,
        /// The attestation-vote buffer is full.
        TooManyAttestationVotes,
        /// The current round attempt has no proposal to challenge/attest.
        NoProposal,
        /// The challenge evidence did not verify (bad signature, hash not
        /// actually conflicting, or worker not omitted).
        ChallengeInvalid,
        /// The evidence's receipt scope byte is unknown.
        InvalidReceiptScope,
        /// This misbehaviour was already slashed for the round attempt
        /// (double-jeopardy guard).
        ChallengeAlreadyClaimed,
        /// `report_round_loss`: the round is neither the task's current
        /// `Attesting` attempt nor a `Finalized` (pre-`Settled`) outcome.
        LossReportWindowClosed,
        /// The committee member already reported a loss delta for this
        /// round.
        DuplicateLossReport,
        /// The loss-report buffer for the round is full.
        TooManyLossReports,
        /// The report's `validation_set_hash` differs from the one the
        /// round's first accepted report pinned.
        ValidationSetMismatch,
        /// M8: the round cadence is paused (`Paused` is `true`), so
        /// `crank_round` will not open a new round or attempt. In-flight
        /// rounds can still be settled/pruned.
        Paused,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Permissionless deadline crank. Performs exactly one transition:
        ///
        /// * no round yet + task `Assigned` (V2) → open Round 1;
        /// * live phase past its deadline → archive the attempt as
        ///   `TimedOut`, then either retry (new attempt, rotated leader) or
        ///   `Close` the round when `MaxAttemptsPerRound` is exhausted;
        /// * terminal round + cadence interval elapsed → open the next round.
        ///
        /// All gates are on-chain state, so no trust in the caller is
        /// required; duplicate cranks fail deterministically
        /// (`DeadlineNotReached` / `IntervalNotElapsed`).
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::crank_round())]
        pub fn crank_round(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_signed(origin)?;
            // M8 emergency pause: freeze the round cadence. Every `crank_round`
            // path either opens Round 1, opens the next round, or archives a
            // timed-out attempt and opens a retry — all of which create a new
            // round or a new attempt. Refuse the whole crank while paused;
            // `settle_round` / `prune_round` remain available so an in-flight
            // round still drains.
            ensure!(!Paused::<T>::get(), Error::<T>::Paused);
            let now = <frame_system::Pallet<T>>::block_number();

            let Some(state) = Rounds::<T>::get(task_id) else {
                // Round cadence entry point: auto-open Round 1 for Assigned
                // V2 tasks.
                return Self::open_round(task_id, 1, 1, now);
            };

            if state.phase.is_live() {
                ensure!(now > state.phase_deadline, Error::<T>::DeadlineNotReached);
                Self::deposit_event(Event::RoundTimedOut {
                    task_id,
                    round_id: state.round_id,
                    attempt: state.attempt,
                    reached_phase: state.phase,
                });
                // M4: an attestation deadline passing without quorum is a
                // failed attestation — archive as `Challenged`; every other
                // live-phase miss is a plain timeout. Both are objective
                // withholding (the leader failed to complete the attempt),
                // slashed at the small escalating per-occurrence rate.
                let failure = if state.phase == RoundPhase::Attesting {
                    RoundPhase::Challenged
                } else {
                    RoundPhase::TimedOut
                };
                Self::slash_leader(
                    task_id,
                    &state,
                    AggregatorSlashReason::Withholding,
                    T::WithholdingSlashBps::get(),
                );
                return Self::fail_attempt(task_id, state, now, failure);
            }

            // Terminal phase: open the next round once the cadence interval
            // has elapsed.
            let ended_at = state.ended_at.unwrap_or(state.phase_deadline);
            let interval: BlockNumberFor<T> = Self::round_interval_blocks(task_id).saturated_into();
            ensure!(
                now >= ended_at.saturating_add(interval),
                Error::<T>::IntervalNotElapsed
            );
            let next_round = state
                .round_id
                .checked_add(1)
                .ok_or(Error::<T>::RoundOverflow)?;
            Self::open_round(task_id, next_round, 1, now)
        }

        /// Leader-only: close the commitment window (`Open` → `CommitClosed`).
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::close_commits())]
        pub fn close_commits(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            let (_, mut state) = Self::ensure_leader_in_phase(origin, task_id, RoundPhase::Open)?;
            Self::advance_phase(&mut state, RoundPhase::CommitClosed);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::CommitsClosed {
                task_id,
                round_id,
                attempt,
            });
            Ok(())
        }

        /// Leader-only: fix the round randomness
        /// (`CommitClosed` → `SeedFinalized`).
        ///
        /// M7: the seed entropy comes from the block hash
        /// `SeedFinalityLagBlocks` below the current head — deep enough to
        /// be GRANDPA-final in normal operation — folded with the canonical
        /// `RoundContext` of the current attempt (see `derive_round_seed`
        /// for the exact domain). Residual trust: the lag is a heuristic
        /// finality depth, not an on-chain finality proof (see the
        /// `SeedFinalityLagBlocks` docs and docs/CONSENSUS.md).
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::finalize_seed())]
        pub fn finalize_seed(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            let (_, mut state) =
                Self::ensure_leader_in_phase(origin, task_id, RoundPhase::CommitClosed)?;
            let seed = Self::derive_round_seed(task_id, state.round_id, state.attempt);
            state.seed = Some(seed);
            Self::advance_phase(&mut state, RoundPhase::SeedFinalized);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::SeedFinalized {
                task_id,
                round_id,
                attempt,
                seed,
            });
            Ok(())
        }

        /// Leader-only: anchor the aggregate proposal (→ `Attesting`).
        ///
        /// Two entry phases (M3):
        ///
        /// * `OpeningsVerified` (V2.1 path): the chain recomputes the
        ///   aggregate sketch as the wrapping-i128 elementwise sum of the
        ///   frozen participants' verified opening contributions and hashes
        ///   it (`sha256("flchain-v2-aggregate-sketch-v1" ‖ 16B-BE values)`).
        ///   A mismatching `aggregate_sketch_hash` is objective on-chain
        ///   evidence of an inconsistent aggregate: the attempt is archived
        ///   as `Challenged` and the round retries (rotated leader) or
        ///   closes. On a match, every participant's epoch sketch status is
        ///   reported `Verified` to the rewards pallet (`T::SketchStatus`),
        ///   replacing the bonded-aggregator `record_epoch_sketch_status`
        ///   path for V2.1 rounds.
        /// * `SeedFinalized` (legacy V2.0 skip): allowed ONLY while at least
        ///   one of the epoch's verified commitments lacks V2.1 vector
        ///   metadata (or none exist). Once every participant is V2.1, the
        ///   openings pipeline is mandatory (`OpeningsRequired`).
        ///
        /// This supersedes task-registry's `record_round`. `AggregateProposed`
        /// stays reserved for Phase 4's proposal/attestation split.
        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::propose_aggregate())]
        #[allow(clippy::too_many_arguments)]
        pub fn propose_aggregate(
            origin: OriginFor<T>,
            task_id: TaskId,
            participant_root: [u8; 32],
            transcript_root: [u8; 32],
            aggregate_sketch_hash: [u8; 32],
            checkpoint_cid: Vec<u8>,
            da_manifest_hash: [u8; 32],
        ) -> DispatchResult {
            let leader = ensure_signed(origin)?;
            let mut state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(leader == state.leader, Error::<T>::NotRoundLeader);
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;

            let v21 = match state.phase {
                RoundPhase::OpeningsVerified => true,
                RoundPhase::SeedFinalized => {
                    // Legacy V2.0 skip: only while on-chain openings are
                    // impossible for at least one participant.
                    let infos = T::CommitmentSource::verified_v2_commitments(task_id, task.epoch);
                    ensure!(
                        infos.is_empty() || infos.iter().any(|info| info.vector_len.is_none()),
                        Error::<T>::OpeningsRequired
                    );
                    false
                }
                _ => return Err(Error::<T>::PhaseMismatch.into()),
            };

            if v21 {
                let participants =
                    RoundParticipants::<T>::get(task_id).ok_or(Error::<T>::PhaseMismatch)?;
                let mut total: Vec<i128> = Vec::new();
                for worker in participants.iter() {
                    let record = RoundOpenings::<T>::get(task_id, worker)
                        .ok_or(Error::<T>::MissingOpening)?;
                    ensure!(
                        record.round_id == state.round_id && record.attempt == state.attempt,
                        Error::<T>::MissingOpening
                    );
                    binding::sum_sketches(&mut total, &record.sketch)
                        .ok_or(Error::<T>::VectorLenMismatch)?;
                }
                let expected = binding::aggregate_sketch_hash(&total);
                if expected != aggregate_sketch_hash {
                    // Objective inconsistency between the leader's claimed
                    // aggregate and the verified openings: challenge the
                    // attempt (archived, never overwritten), slash the
                    // leader at the wrong-aggregate tier (M4, evicts from
                    // the leader registry) and retry/close.
                    let now = <frame_system::Pallet<T>>::block_number();
                    let (round_id, attempt) = (state.round_id, state.attempt);
                    Self::deposit_event(Event::RoundChallenged {
                        task_id,
                        round_id,
                        attempt,
                        expected_sketch_hash: expected,
                        proposed_sketch_hash: aggregate_sketch_hash,
                    });
                    Self::slash_leader(
                        task_id,
                        &state,
                        AggregatorSlashReason::WrongAggregate,
                        T::WrongAggregateSlashBps::get(),
                    );
                    return Self::fail_attempt(task_id, state, now, RoundPhase::Challenged);
                }
                // On-chain sketch consistency proven: report Verified sketch
                // status for every frozen participant (idempotent).
                for worker in participants.iter() {
                    T::SketchStatus::note_sketch_verified(task.epoch, worker);
                }
            }

            let cid: CidOf<T> = checkpoint_cid
                .try_into()
                .map_err(|_| Error::<T>::CheckpointCidTooLong)?;
            state.proposal = Some(AggregateProposalOf::<T> {
                participant_root,
                transcript_root,
                aggregate_sketch_hash,
                checkpoint_cid: cid,
                da_manifest_hash,
            });
            Self::advance_phase(&mut state, RoundPhase::Attesting);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::AggregateProposed {
                task_id,
                round_id,
                attempt,
                leader,
            });
            Ok(())
        }

        /// LEGACY dev bridge (`Attesting` → `Finalized`), superseded by M4
        /// committee attestation (`attest_round`). Gated behind the
        /// genesis-configurable [`AllowUnattested`] flag — dev chains only;
        /// production chain specs MUST set `allow_unattested_finalize:
        /// false` (viable since spec 13: the verifier sidecar +
        /// `attest_round` are the real finalization path).
        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::finalize_unattested())]
        pub fn finalize_unattested(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_signed(origin)?;
            ensure!(
                AllowUnattested::<T>::get(),
                Error::<T>::UnattestedFinalizeDisabled
            );
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::Attesting,
                Error::<T>::PhaseMismatch
            );
            Self::do_finalize_round(task_id, state, true)
        }

        /// Permissionless bookkeeping: mark a `Finalized` round outcome as
        /// `Settled` (rewards for the round have been accounted; the
        /// retention clock for pruning starts from round distance, not from
        /// settlement time).
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::settle_round())]
        pub fn settle_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();
            RoundOutcomes::<T>::try_mutate(task_id, round_id, |maybe| -> DispatchResult {
                let outcome = maybe.as_mut().ok_or(Error::<T>::RoundOutcomeNotFound)?;
                ensure!(
                    outcome.phase == RoundPhase::Finalized,
                    Error::<T>::RoundNotFinalized
                );
                ensure!(outcome.settled_at.is_none(), Error::<T>::AlreadySettled);
                outcome.phase = RoundPhase::Settled;
                outcome.settled_at = Some(now);
                Ok(())
            })?;
            // Keep the live state's phase in sync when the settled round is
            // still the task's most recent round.
            Rounds::<T>::mutate(task_id, |maybe| {
                if let Some(state) = maybe
                    && state.round_id == round_id
                    && state.phase == RoundPhase::Finalized
                {
                    state.phase = RoundPhase::Settled;
                }
            });
            Self::deposit_event(Event::RoundSettled { task_id, round_id });
            Ok(())
        }

        /// Prune one old round's outcome + attempt history. Permissionless
        /// once the retention window elapsed (`round_id + RetentionRounds <=
        /// current round`); Root may prune earlier in emergencies. Only
        /// `Settled` or `Closed` rounds are prunable, and never the task's
        /// current round. The canonical checkpoint pointer holds its own CID
        /// copy and is unaffected.
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::prune_round())]
        pub fn prune_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            let is_root = ensure_root(origin.clone()).is_ok();
            if !is_root {
                ensure_signed(origin)?;
            }
            let current = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(round_id != current.round_id, Error::<T>::RoundStillCurrent);
            let outcome = RoundOutcomes::<T>::get(task_id, round_id)
                .ok_or(Error::<T>::RoundOutcomeNotFound)?;
            ensure!(
                matches!(outcome.phase, RoundPhase::Settled | RoundPhase::Closed),
                Error::<T>::RoundNotPrunable
            );
            if !is_root {
                ensure!(
                    round_id.saturating_add(T::RetentionRounds::get()) <= current.round_id,
                    Error::<T>::RetentionNotElapsed
                );
            }
            RoundOutcomes::<T>::remove(task_id, round_id);
            AttemptHistory::<T>::remove(task_id, round_id);
            RoundLossReports::<T>::remove(task_id, round_id);
            RoundLossValidationSet::<T>::remove(task_id, round_id);
            if let Some(epoch) = outcome.task_epoch {
                FinalizedEpochRounds::<T>::remove(task_id, epoch);
            }
            Self::deposit_event(Event::RoundPruned { task_id, round_id });
            Ok(())
        }

        /// Set the task's round cadence (`target_round_interval_blocks`).
        /// Task creator or Root only.
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::set_round_interval())]
        pub fn set_round_interval(
            origin: OriginFor<T>,
            task_id: TaskId,
            interval_blocks: u32,
        ) -> DispatchResult {
            if ensure_root(origin.clone()).is_err() {
                let who = ensure_signed(origin)?;
                let creator = flchain_task_registry::Pallet::<T>::task_creators(task_id)
                    .ok_or(Error::<T>::TaskNotFound)?;
                ensure!(who == creator, Error::<T>::NotTaskOwner);
            } else {
                ensure!(
                    flchain_task_registry::Pallet::<T>::tasks(task_id).is_some(),
                    Error::<T>::TaskNotFound
                );
            }
            ensure!(interval_blocks >= 1, Error::<T>::InvalidInterval);
            RoundInterval::<T>::insert(task_id, interval_blocks);
            Self::deposit_event(Event::RoundIntervalSet {
                task_id,
                interval_blocks,
            });
            Ok(())
        }

        /// Worker-signed (M3): submit the V2.1 coordinate openings for the
        /// caller's verified commitment in the current round attempt, while
        /// the round is `SeedFinalized`.
        ///
        /// The chain — not the worker — derives the opened coordinates:
        /// `seed* = sha256("flchain-v2.1-opening-seed" ‖ round_seed ‖
        /// RoundContext::hash(shard_id = 0))`, then the shared V2
        /// rejection-sampling derivation selects `min(sketch_dim,
        /// vector_len)` distinct signed indices. Entry `k` of `openings`
        /// must open derived coordinate `k`: its Merkle path is verified
        /// against the worker's committed `update_root` (the leaf embeds
        /// the derived index, so an opening of any other coordinate fails),
        /// and `|value|` must not exceed the task's
        /// `max_l2_norm_quantized`. Only fully-verified opening sets are
        /// stored (as the worker's sketch contribution `sign_k * value_k`).
        #[pallet::call_index(8)]
        #[pallet::weight(T::WeightInfo::submit_openings(openings.len() as u32))]
        pub fn submit_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            openings: BoundedVec<CoordinateOpeningOf<T>, T::MaxOpenedCoords>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::SeedFinalized,
                Error::<T>::PhaseMismatch
            );
            let seed = state.seed.ok_or(Error::<T>::SeedMissing)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            let sketch_config = task.sketch_config.ok_or(Error::<T>::NotSketchTask)?;

            let infos = T::CommitmentSource::verified_v2_commitments(task_id, task.epoch);
            let info: V2CommitmentInfo<T::AccountId> = infos
                .into_iter()
                .find(|info| info.worker == who)
                .ok_or(Error::<T>::NotRoundParticipant)?;
            let vector_len = info.vector_len.ok_or(Error::<T>::LegacyCommitment)?;
            ensure!(vector_len > 0, Error::<T>::LegacyCommitment);

            // One verified opening set per (worker, round, attempt).
            if let Some(existing) = RoundOpenings::<T>::get(task_id, &who) {
                ensure!(
                    existing.round_id != state.round_id || existing.attempt != state.attempt,
                    Error::<T>::DuplicateOpening
                );
            }
            // Vector-length uniformity across the attempt's openings (the
            // sketch sum is only meaningful over one coordinate space).
            for (_, record) in RoundOpenings::<T>::iter_prefix(task_id) {
                if record.round_id == state.round_id && record.attempt == state.attempt {
                    ensure!(
                        record.vector_len == vector_len,
                        Error::<T>::VectorLenMismatch
                    );
                }
            }

            let count = sketch_config.sketch_dim.min(vector_len);
            ensure!(
                count <= T::MaxOpenedCoords::get(),
                Error::<T>::TooManyOpenedCoords
            );
            ensure!(
                openings.len() as u32 == count,
                Error::<T>::OpeningCountMismatch
            );

            // Opening coordinates: derived from the finalized round seed and
            // the round-attempt domain — the worker cannot choose them.
            let ctx = Self::round_context(task_id, 0).ok_or(Error::<T>::RoundNotFound)?;
            let opening_seed = binding::derive_opening_seed(&seed, &ctx.hash());
            let coords =
                binding::derive_signed_coordinates(&opening_seed, vector_len as u64, count)
                    .ok_or(Error::<T>::CoordinateDerivationFailed)?;

            let mut sketch: Vec<i128> = Vec::with_capacity(coords.len());
            for (coord, opening) in coords.iter().zip(openings.iter()) {
                ensure!(
                    opening.value.unsigned_abs() <= sketch_config.max_l2_norm_quantized,
                    Error::<T>::OpeningValueOutOfRange
                );
                ensure!(
                    binding::verify_coordinate_opening(
                        &info.update_root,
                        coord.index,
                        opening.value,
                        &opening.salt,
                        &opening.siblings,
                    ),
                    Error::<T>::OpeningProofInvalid
                );
                sketch.push(if coord.positive {
                    opening.value
                } else {
                    opening.value.wrapping_neg()
                });
            }
            let sketch: BoundedVec<i128, T::MaxOpenedCoords> = sketch
                .try_into()
                .map_err(|_| Error::<T>::TooManyOpenedCoords)?;

            RoundOpenings::<T>::insert(
                task_id,
                &who,
                OpeningRecordOf::<T> {
                    round_id: state.round_id,
                    attempt: state.attempt,
                    shard_index: info.shard_index,
                    vector_len,
                    sketch,
                },
            );
            Self::deposit_event(Event::OpeningSubmitted {
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                worker: who,
                opened_coords: count,
            });
            Ok(())
        }

        /// Leader-only (M3): freeze the round's participant set and advance
        /// `SeedFinalized → OpeningsVerified` (the reserved Phase-2 state).
        ///
        /// Every verified V2 commitment of the round's epoch must either
        /// have a verified opening for the current attempt or be listed in
        /// `dropped` (dropout). A worker WITH a verified opening cannot be
        /// dropped — the leader cannot censor honest openers. Requires every
        /// commitment to be V2.1 (legacy V2.0 rounds skip this phase and
        /// propose directly from `SeedFinalized`).
        #[pallet::call_index(9)]
        #[pallet::weight(T::WeightInfo::close_openings())]
        pub fn close_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            dropped: Vec<T::AccountId>,
        ) -> DispatchResult {
            let (_, mut state) =
                Self::ensure_leader_in_phase(origin, task_id, RoundPhase::SeedFinalized)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            let infos = T::CommitmentSource::verified_v2_commitments(task_id, task.epoch);
            ensure!(!infos.is_empty(), Error::<T>::NoOpeningParticipants);
            ensure!(
                dropped.len() <= infos.len(),
                Error::<T>::UnknownDroppedWorker
            );
            for account in dropped.iter() {
                ensure!(
                    infos.iter().any(|info| &info.worker == account),
                    Error::<T>::UnknownDroppedWorker
                );
            }

            let mut included: Vec<T::AccountId> = Vec::with_capacity(infos.len());
            for info in infos.iter() {
                // Every participant must be V2.1: mixed rounds use the
                // legacy skip path instead.
                ensure!(info.vector_len.is_some(), Error::<T>::LegacyCommitment);
                let has_opening = RoundOpenings::<T>::get(task_id, &info.worker)
                    .map(|record| {
                        record.round_id == state.round_id && record.attempt == state.attempt
                    })
                    .unwrap_or(false);
                if dropped.contains(&info.worker) {
                    ensure!(!has_opening, Error::<T>::CannotDropOpened);
                } else {
                    ensure!(has_opening, Error::<T>::MissingOpening);
                    // One opening (and one sketch contribution) per ACCOUNT:
                    // an account holding several shard commitments is
                    // deduplicated — its opening binds its first listed
                    // commitment this milestone (per-shard round
                    // instantiation is M6).
                    if !included.contains(&info.worker) {
                        included.push(info.worker.clone());
                    }
                }
            }
            ensure!(!included.is_empty(), Error::<T>::NoOpeningParticipants);
            let participants: BoundedVec<T::AccountId, T::MaxRoundParticipants> = included
                .try_into()
                .map_err(|_| Error::<T>::TooManyParticipants)?;
            let (participant_count, dropped_count) =
                (participants.len() as u32, dropped.len() as u32);
            RoundParticipants::<T>::insert(task_id, participants);

            Self::advance_phase(&mut state, RoundPhase::OpeningsVerified);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::RoundOpeningsVerified {
                task_id,
                round_id,
                attempt,
                participants: participant_count,
                dropped: dropped_count,
            });
            Ok(())
        }

        /// Committee-signed (M4): cast an attestation vote on the current
        /// round attempt's proposal, while the round is `Attesting`.
        ///
        /// * The committee is the active DPoS delegate set (validators
        ///   double as verifiers — `Config::AttestationCommittee`).
        /// * `proposal_hash` must equal the attempt's canonical proposal
        ///   binding hash ([`crate::PROPOSAL_BINDING_DOMAIN`]): the hash
        ///   covers the `RoundContext` (task, round, attempt, model,
        ///   params) and every proposal field, so a vote cast for an older
        ///   proposal or a rotated attempt is rejected
        ///   (`ProposalHashMismatch`).
        /// * `ceil(2c/3)` approvals → `Finalized` (same effects as the
        ///   legacy `finalize_unattested`: checkpoint pointer, epoch
        ///   advance, outcome archive).
        /// * `ceil(2c/3)` rejections → the attempt is archived as
        ///   `Challenged`, the leader is slashed at the wrong-aggregate
        ///   tier and evicted, and the round retries or closes.
        /// * A deadline passing without quorum is handled by `crank_round`
        ///   (archived as `Challenged`, withholding slash).
        #[pallet::call_index(10)]
        #[pallet::weight(T::WeightInfo::attest_round())]
        pub fn attest_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            proposal_hash: [u8; 32],
            approve: bool,
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            ensure!(
                T::AttestationCommittee::is_member(&voter),
                Error::<T>::NotCommitteeMember
            );
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::Attesting,
                Error::<T>::PhaseMismatch
            );
            let expected =
                Self::proposal_binding_hash(task_id, &state).ok_or(Error::<T>::NoProposal)?;
            ensure!(proposal_hash == expected, Error::<T>::ProposalHashMismatch);

            let votes = AttestationVotes::<T>::try_mutate(
                task_id,
                |votes| -> Result<
                    BoundedVec<(T::AccountId, bool), T::MaxAttestationVotes>,
                    DispatchError,
                > {
                    ensure!(
                        !votes.iter().any(|(existing, _)| existing == &voter),
                        Error::<T>::DuplicateAttestation
                    );
                    votes
                        .try_push((voter.clone(), approve))
                        .map_err(|_| Error::<T>::TooManyAttestationVotes)?;
                    Ok(votes.clone())
                },
            )?;
            Self::deposit_event(Event::RoundAttested {
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                voter,
                approve,
            });

            // Threshold: ceil(2c/3) of the current committee (same rule as
            // fl-pow audit votes).
            let members = T::AttestationCommittee::member_count().max(1);
            let threshold = (2 * members).div_ceil(3).max(1);
            let approvals = votes.iter().filter(|(_, vote)| *vote).count() as u32;
            let rejections = votes.len() as u32 - approvals;

            if approvals >= threshold {
                AttestationVotes::<T>::remove(task_id);
                return Self::do_finalize_round(task_id, state, false);
            }
            if rejections >= threshold {
                AttestationVotes::<T>::remove(task_id);
                let now = <frame_system::Pallet<T>>::block_number();
                Self::deposit_event(Event::AttestationRejected {
                    task_id,
                    round_id: state.round_id,
                    attempt: state.attempt,
                });
                Self::slash_leader(
                    task_id,
                    &state,
                    AggregatorSlashReason::WrongAggregate,
                    T::WrongAggregateSlashBps::get(),
                );
                return Self::fail_attempt(task_id, state, now, RoundPhase::Challenged);
            }
            Ok(())
        }

        /// Permissionless (M4): submit objective, on-chain-verifiable
        /// evidence of leader misbehaviour in the task's CURRENT round
        /// attempt. Two evidence classes (the other two slash conditions —
        /// wrong aggregates and withholding — are detected by the chain
        /// itself in `propose_aggregate` / `crank_round`):
        ///
        /// * [`RoundChallengeEvidence::ConflictingProposal`]: a leader
        ///   sr25519 signature over a SECOND proposal binding hash for the
        ///   same round attempt. 30% slash + eviction; a live `Attesting`
        ///   attempt is archived as `Challenged`.
        /// * [`RoundChallengeEvidence::SelectiveOmission`]: a leader-signed
        ///   submission receipt (issued over gRPC — see
        ///   [`crate::RECEIPT_DOMAIN`]) for a worker absent from the frozen
        ///   `RoundParticipants` set. 20% slash.
        #[pallet::call_index(11)]
        #[pallet::weight(T::WeightInfo::submit_round_challenge())]
        pub fn submit_round_challenge(
            origin: OriginFor<T>,
            task_id: TaskId,
            evidence: RoundChallengeEvidence<T::AccountId>,
        ) -> DispatchResult {
            let challenger = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;

            match evidence {
                RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash,
                    signature,
                } => {
                    ensure!(
                        ConflictClaims::<T>::get(task_id) != Some((state.round_id, state.attempt)),
                        Error::<T>::ChallengeAlreadyClaimed
                    );
                    let stored = Self::proposal_binding_hash(task_id, &state)
                        .ok_or(Error::<T>::NoProposal)?;
                    // The alternative must actually conflict …
                    ensure!(
                        alternative_proposal_hash != stored,
                        Error::<T>::ChallengeInvalid
                    );
                    // … and carry the leader's signature.
                    ensure!(
                        T::LeaderSignature::verify(
                            &state.leader,
                            &alternative_proposal_hash,
                            &signature,
                        ),
                        Error::<T>::ChallengeInvalid
                    );
                    ConflictClaims::<T>::insert(task_id, (state.round_id, state.attempt));
                    Self::deposit_event(Event::RoundChallengeAccepted {
                        task_id,
                        round_id: state.round_id,
                        attempt: state.attempt,
                        challenger,
                        reason: AggregatorSlashReason::ConflictingProposal,
                    });
                    Self::slash_leader(
                        task_id,
                        &state,
                        AggregatorSlashReason::ConflictingProposal,
                        T::ConflictingProposalSlashBps::get(),
                    );
                    if state.phase == RoundPhase::Attesting {
                        AttestationVotes::<T>::remove(task_id);
                        let now = <frame_system::Pallet<T>>::block_number();
                        return Self::fail_attempt(task_id, state, now, RoundPhase::Challenged);
                    }
                    Ok(())
                }
                RoundChallengeEvidence::SelectiveOmission {
                    worker,
                    scope,
                    index,
                    payload_hash,
                    signature,
                } => {
                    ensure!(
                        scope == RECEIPT_SCOPE_CHUNK || scope == RECEIPT_SCOPE_OPENING,
                        Error::<T>::InvalidReceiptScope
                    );
                    ensure!(
                        OmissionClaims::<T>::get(task_id, &worker)
                            != Some((state.round_id, state.attempt)),
                        Error::<T>::ChallengeAlreadyClaimed
                    );
                    // Omission is only provable once the participant set is
                    // frozen for this attempt.
                    let participants =
                        RoundParticipants::<T>::get(task_id).ok_or(Error::<T>::PhaseMismatch)?;
                    ensure!(
                        !participants.contains(&worker),
                        Error::<T>::ChallengeInvalid
                    );
                    let digest = Self::receipt_digest(
                        &worker,
                        task_id,
                        state.round_id,
                        state.attempt,
                        scope,
                        index,
                        &payload_hash,
                    );
                    ensure!(
                        T::LeaderSignature::verify(&state.leader, &digest, &signature),
                        Error::<T>::ChallengeInvalid
                    );
                    OmissionClaims::<T>::insert(task_id, &worker, (state.round_id, state.attempt));
                    Self::deposit_event(Event::RoundChallengeAccepted {
                        task_id,
                        round_id: state.round_id,
                        attempt: state.attempt,
                        challenger,
                        reason: AggregatorSlashReason::SelectiveOmission,
                    });
                    Self::slash_leader(
                        task_id,
                        &state,
                        AggregatorSlashReason::SelectiveOmission,
                        T::SelectiveOmissionSlashBps::get(),
                    );
                    Ok(())
                }
            }
        }

        /// Committee-signed (spec 14 / M5): report the round's validation
        /// loss delta against the proposed/finalized checkpoint and a
        /// pinned validation set.
        ///
        /// * Caller must be an attestation-committee member (active DPoS
        ///   delegates — the verifier sidecar computes the value against
        ///   the canonical checkpoint + the validation set identified by
        ///   `validation_set_hash`; the actual evaluation needs the Phase 6
        ///   data plane, so today only the chain surface + median math
        ///   land).
        /// * Accepted while the round is the task's current `Attesting`
        ///   attempt, or after it `Finalized` but before it `Settled`
        ///   (settlement consumes the value).
        /// * `validation_set_hash` is pinned by the FIRST accepted report;
        ///   mismatching later reports are rejected.
        /// * One report per committee member per round; the MEDIAN (lower
        ///   median for even counts) of all reports is stored in the round
        ///   outcome's `loss_report` and exposed to the rewards pallet via
        ///   `epoch_round_loss_delta` (the `RoundLossProvider` runtime
        ///   wiring), which clips it to `±MaxLossDeltaMilli` and folds it
        ///   into the ContributionWeight performance term.
        #[pallet::call_index(12)]
        #[pallet::weight(T::WeightInfo::report_round_loss())]
        pub fn report_round_loss(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
            loss_delta_milli: i32,
            validation_set_hash: [u8; 32],
        ) -> DispatchResult {
            let reporter = ensure_signed(origin)?;
            ensure!(
                T::AttestationCommittee::is_member(&reporter),
                Error::<T>::NotCommitteeMember
            );

            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            let live_attesting = state.round_id == round_id && state.phase == RoundPhase::Attesting;
            let finalized_outcome = RoundOutcomes::<T>::get(task_id, round_id)
                .map(|outcome| outcome.phase == RoundPhase::Finalized)
                .unwrap_or(false);
            ensure!(
                live_attesting || finalized_outcome,
                Error::<T>::LossReportWindowClosed
            );

            match RoundLossValidationSet::<T>::get(task_id, round_id) {
                Some(pinned) => ensure!(
                    pinned == validation_set_hash,
                    Error::<T>::ValidationSetMismatch
                ),
                None => RoundLossValidationSet::<T>::insert(task_id, round_id, validation_set_hash),
            }

            RoundLossReports::<T>::try_mutate(task_id, round_id, |reports| -> DispatchResult {
                ensure!(
                    !reports.iter().any(|(who, _)| who == &reporter),
                    Error::<T>::DuplicateLossReport
                );
                reports
                    .try_push((reporter.clone(), loss_delta_milli))
                    .map_err(|_| Error::<T>::TooManyLossReports)?;
                Ok(())
            })?;

            // Fold the running median into an already-Finalized outcome
            // immediately; for a live Attesting round the fold happens in
            // `do_finalize_round`.
            // A report was just pushed, so the median exists; the fallback
            // (this report's own value) keeps the runtime panic-free.
            let median = Self::round_loss_median(task_id, round_id).unwrap_or(loss_delta_milli);
            if finalized_outcome {
                RoundOutcomes::<T>::mutate(task_id, round_id, |maybe| {
                    if let Some(outcome) = maybe {
                        outcome.loss_report = Some((median, validation_set_hash));
                    }
                });
            }

            Self::deposit_event(Event::RoundLossReported {
                task_id,
                round_id,
                reporter,
                loss_delta_milli,
                median_loss_delta_milli: median,
            });
            Ok(())
        }

        /// M8 governance emergency pause. Root/governance sets the round-cadence
        /// pause flag ([`Paused`]): when `true`, `crank_round` opens no new round
        /// or attempt, so no fresh training round can start; already-live rounds
        /// still `settle_round` / `prune_round`. This is the rollback-safety
        /// control — pause, roll the runtime back (or resolve an incident), then
        /// unpause. Idempotent (setting the current value re-emits the event).
        #[pallet::call_index(13)]
        #[pallet::weight(T::WeightInfo::set_paused())]
        pub fn set_paused(origin: OriginFor<T>, paused: bool) -> DispatchResult {
            ensure_root(origin)?;
            Paused::<T>::put(paused);
            Self::deposit_event(Event::PausedSet { paused });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Deterministic leader for (task, round, attempt): hash-based base
        /// index over the ordered bonded-aggregator registry, shifted by
        /// `attempt - 1` so every retry rotates to the next candidate.
        /// Replaces task-registry's `selected_aggregator` +
        /// `rotate_aggregator` (rotation is now the attempt bump).
        pub fn round_leader(
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
        ) -> Option<T::AccountId> {
            let list = flchain_task_registry::AggregatorList::<T>::get();
            if list.is_empty() {
                return None;
            }
            let seed = (b"FLCHAIN-AGG-LEADER-V2".as_slice(), task_id, round_id)
                .using_encoded(sp_io::hashing::blake2_256);
            let base = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
            let len = list.len() as u32;
            let index = base
                .wrapping_add(attempt.saturating_sub(1))
                .checked_rem(len)
                .unwrap_or(0) as usize;
            list.get(index).cloned()
        }

        /// Whether the aggregation round that aggregated training epoch
        /// `epoch` of `task_id` reached `Finalized` (or later `Settled`).
        /// Backs the rewards pallet's `RoundFinalizedProvider` settlement
        /// gate (wired in the runtime; no crate dependency in either
        /// direction).
        pub fn is_epoch_round_finalized(task_id: TaskId, epoch: u32) -> bool {
            FinalizedEpochRounds::<T>::contains_key(task_id, epoch)
        }

        /// Committee-median loss delta (milli-units) of the round that
        /// aggregated training epoch `epoch`; `None` while unreported or
        /// unfinalized. Backs the rewards pallet's `RoundLossProvider`
        /// (runtime wiring; spec 14).
        pub fn epoch_round_loss_delta(task_id: TaskId, epoch: u32) -> Option<i32> {
            let round_id = FinalizedEpochRounds::<T>::get(task_id, epoch)?;
            RoundOutcomes::<T>::get(task_id, round_id)?
                .loss_report
                .map(|(delta, _)| delta)
        }

        /// Median (lower median for even counts — deterministic and
        /// conservative) of the round's committee loss reports.
        fn round_loss_median(task_id: TaskId, round_id: RoundId) -> Option<i32> {
            let reports = RoundLossReports::<T>::get(task_id, round_id);
            if reports.is_empty() {
                return None;
            }
            let mut values: Vec<i32> = reports.iter().map(|(_, value)| *value).collect();
            values.sort_unstable();
            Some(values[(values.len() - 1) / 2])
        }

        /// Effective `target_round_interval_blocks` for a task.
        pub fn round_interval_blocks(task_id: TaskId) -> u32 {
            RoundInterval::<T>::get(task_id)
                .unwrap_or_else(T::DefaultRoundIntervalBlocks::get)
                .max(1)
        }

        /// Genesis hash as raw 32 bytes (domain separation across chains).
        pub fn genesis_hash_bytes() -> [u8; 32] {
            let hash = <frame_system::Pallet<T>>::block_hash(BlockNumberFor::<T>::zero());
            let bytes = hash.as_ref();
            let mut out = [0u8; 32];
            let len = bytes.len().min(32);
            out[..len].copy_from_slice(&bytes[..len]);
            out
        }

        /// Build the canonical [`RoundContext`] for the task's CURRENT round
        /// attempt and the given shard. `None` when the task or round does
        /// not exist. Exported for fl-pow / Python reuse (M3 binds worker
        /// submissions to this domain).
        pub fn round_context(task_id: TaskId, shard_id: u16) -> Option<RoundContext> {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)?;
            let state = Rounds::<T>::get(task_id)?;
            Some(RoundContext {
                protocol_version: T::FlProtocolVersion::get(),
                genesis_hash: Self::genesis_hash_bytes(),
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                shard_id,
                model_hash: task.model_hash,
                params_id: task
                    .sketch_config
                    .map(|config| config.params_id)
                    .unwrap_or_default(),
                verification_profile: task.verification_profile,
            })
        }

        /// Canonical binding hash of the CURRENT round attempt's proposal
        /// (M4): `blake2_256(PROPOSAL_BINDING_DOMAIN ‖ RoundContext::hash
        /// (shard 0) ‖ participant_root ‖ transcript_root ‖
        /// aggregate_sketch_hash ‖ blake2_256(checkpoint_cid) ‖
        /// da_manifest_hash)`. `None` when no proposal is stored. Attestation
        /// votes and conflicting-proposal evidence bind to this hash; Python
        /// twin: `flchain_fl.receipts.proposal_binding_hash`.
        pub fn proposal_binding_hash(task_id: TaskId, state: &RoundStateOf<T>) -> Option<[u8; 32]> {
            let proposal = state.proposal.as_ref()?;
            let ctx_hash = Self::round_context(task_id, 0)?.hash();
            let cid_hash = sp_io::hashing::blake2_256(proposal.checkpoint_cid.as_slice());
            let mut preimage = Vec::with_capacity(PROPOSAL_BINDING_DOMAIN.len() + 32 * 6);
            preimage.extend_from_slice(PROPOSAL_BINDING_DOMAIN);
            preimage.extend_from_slice(&ctx_hash);
            preimage.extend_from_slice(&proposal.participant_root);
            preimage.extend_from_slice(&proposal.transcript_root);
            preimage.extend_from_slice(&proposal.aggregate_sketch_hash);
            preimage.extend_from_slice(&cid_hash);
            preimage.extend_from_slice(&proposal.da_manifest_hash);
            Some(sp_io::hashing::blake2_256(&preimage))
        }

        /// Aggregator submission-receipt digest (M4): the message the leader
        /// signs in its gRPC responses. Layout (see
        /// [`crate::RECEIPT_DOMAIN`]): domain bytes raw, then SCALE-encoded
        /// worker / task / round / attempt / index (fixed-width LE),
        /// one scope byte, and the raw 32-byte payload hash. Python twin:
        /// `flchain_fl.receipts.receipt_digest`.
        pub fn receipt_digest(
            worker: &T::AccountId,
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            scope: u8,
            index: u32,
            payload_hash: &[u8; 32],
        ) -> [u8; 32] {
            let mut preimage =
                Vec::with_capacity(RECEIPT_DOMAIN.len() + 32 + 8 + 4 + 4 + 1 + 4 + 32);
            preimage.extend_from_slice(RECEIPT_DOMAIN);
            preimage.extend_from_slice(&worker.encode());
            preimage.extend_from_slice(&task_id.encode());
            preimage.extend_from_slice(&round_id.encode());
            preimage.extend_from_slice(&attempt.encode());
            preimage.push(scope);
            preimage.extend_from_slice(&index.encode());
            preimage.extend_from_slice(payload_hash);
            sp_io::hashing::blake2_256(&preimage)
        }

        /// Slash the current attempt's leader at `bps` of its remaining
        /// aggregator bond (task-registry `AGGREGATOR_RESERVE_ID` named
        /// reserve) and, for 30%-tier slashes, evict it from the
        /// leader-election registry.
        fn slash_leader(
            task_id: TaskId,
            state: &RoundStateOf<T>,
            reason: AggregatorSlashReason,
            slash_bps: u32,
        ) {
            let _ =
                flchain_task_registry::Pallet::<T>::slash_aggregator_bond(&state.leader, slash_bps);
            if matches!(
                reason,
                AggregatorSlashReason::WrongAggregate | AggregatorSlashReason::ConflictingProposal
            ) {
                flchain_task_registry::Pallet::<T>::evict_aggregator(&state.leader);
            }
            Self::deposit_event(Event::LeaderSlashed {
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                leader: state.leader.clone(),
                reason,
                slash_bps,
            });
        }

        /// Shared finalization effects (`Attesting` → `Finalized`), used by
        /// the M4 attestation quorum and the legacy `finalize_unattested`
        /// dev bridge:
        /// * the canonical checkpoint pointer is updated (the ONLY place it
        ///   ever is),
        /// * the round outcome is archived and the epoch→round index
        ///   written,
        /// * the task's training epoch is advanced (best-effort), replacing
        ///   the fl-pow `advance_task_epoch` path for V2 tasks.
        fn do_finalize_round(
            task_id: TaskId,
            mut state: RoundStateOf<T>,
            unattested: bool,
        ) -> DispatchResult {
            let now = <frame_system::Pallet<T>>::block_number();
            let proposal = state.proposal.clone().ok_or(Error::<T>::PhaseMismatch)?;

            // The training epoch this round aggregated: task.epoch BEFORE the
            // epoch advance below. Recorded so rewards settlement can gate
            // epoch E's V2 contributions on "the round for epoch E is
            // Finalized" (see RoundFinalizedProvider in flchain-rewards).
            let task_epoch =
                flchain_task_registry::Pallet::<T>::tasks(task_id).map(|task| task.epoch);

            state.phase = RoundPhase::Finalized;
            state.ended_at = Some(now);

            // Canonical checkpoint pointer: updated ONLY on Finalized.
            CanonicalCheckpoint::<T>::insert(
                task_id,
                (state.round_id, proposal.checkpoint_cid.clone()),
            );
            if let Some(epoch) = task_epoch {
                FinalizedEpochRounds::<T>::insert(task_id, epoch, state.round_id);
            }
            RoundOutcomes::<T>::insert(
                task_id,
                state.round_id,
                RoundOutcomeOf::<T> {
                    round_id: state.round_id,
                    attempt: state.attempt,
                    leader: state.leader.clone(),
                    phase: RoundPhase::Finalized,
                    proposal: Some(proposal),
                    finalized_at: Some(now),
                    settled_at: None,
                    ended_at: now,
                    task_epoch,
                    // Spec 14: fold any loss reports cast during Attesting
                    // (median, bound to the pinned validation set).
                    loss_report: Self::round_loss_median(task_id, state.round_id)
                        .zip(RoundLossValidationSet::<T>::get(task_id, state.round_id)),
                },
            );
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);

            // Drive the training-epoch counter from the finalized round
            // (V2 path). Best-effort: a task completed mid-round must not
            // block finalization of the aggregate that was produced.
            let _ = flchain_task_registry::Pallet::<T>::advance_task_epoch_unchecked(task_id);

            Self::deposit_event(Event::RoundFinalized {
                task_id,
                round_id,
                attempt,
                unattested,
            });
            Ok(())
        }

        /// Forward-only phase step within the live attempt: sets the new
        /// phase and resets the phase deadline.
        fn advance_phase(state: &mut RoundStateOf<T>, next: RoundPhase) {
            debug_assert!(state.phase.is_live() && (next.is_live() || next.is_terminal()));
            let now = <frame_system::Pallet<T>>::block_number();
            state.phase = next;
            state.phase_deadline =
                now.saturating_add(T::PhaseTimeoutBlocks::get().saturated_into());
        }

        /// Common gate for leader-driven transitions. Note the deadline is
        /// enforced lazily: until someone actually cranks the timeout, the
        /// leader may still make progress (crank and leader race; the first
        /// included extrinsic wins deterministically).
        fn ensure_leader_in_phase(
            origin: OriginFor<T>,
            task_id: TaskId,
            expected: RoundPhase,
        ) -> Result<(T::AccountId, RoundStateOf<T>), sp_runtime::DispatchError> {
            let who = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(state.phase == expected, Error::<T>::PhaseMismatch);
            ensure!(who == state.leader, Error::<T>::NotRoundLeader);
            Ok((who, state))
        }

        /// Open a new round attempt with a fresh `Open` state and a leader
        /// snapshot. Used for round 1, retries and follow-up rounds.
        fn open_round(
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            now: BlockNumberFor<T>,
        ) -> DispatchResult {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssignable
            );
            ensure!(
                task.verification_profile == VerificationProfile::V2Sketch,
                Error::<T>::NotSketchTask
            );
            let leader =
                Self::round_leader(task_id, round_id, attempt).ok_or(Error::<T>::NoAggregators)?;
            // M3: openings and the frozen participant set are bound to one
            // round attempt; a new attempt/round restarts the pipeline
            // (workers resubmit against the new seed). Bounded by the
            // participant cap, plus slack for stale records.
            let _ = RoundOpenings::<T>::clear_prefix(
                task_id,
                T::MaxRoundParticipants::get().saturating_mul(2),
                None,
            );
            RoundParticipants::<T>::remove(task_id);
            // M4: attestation votes bind to one attempt's proposal hash;
            // stale votes are also rejected by the hash check, but clearing
            // keeps the buffer bounded across attempts.
            AttestationVotes::<T>::remove(task_id);
            // Spec 14: loss reports bind to one attempt's proposed
            // checkpoint; a retried (or fresh) round starts with none.
            RoundLossReports::<T>::remove(task_id, round_id);
            RoundLossValidationSet::<T>::remove(task_id, round_id);
            let deadline = now.saturating_add(T::PhaseTimeoutBlocks::get().saturated_into());
            Rounds::<T>::insert(
                task_id,
                RoundStateData {
                    round_id,
                    attempt,
                    phase: RoundPhase::Open,
                    leader: leader.clone(),
                    opened_at: now,
                    phase_deadline: deadline,
                    ended_at: None,
                    seed: None,
                    proposal: None,
                },
            );
            Self::deposit_event(Event::RoundOpened {
                task_id,
                round_id,
                attempt,
                leader,
                phase_deadline: deadline,
            });
            Ok(())
        }

        /// Archive a failed attempt (`TimedOut` on a deadline miss,
        /// `Challenged` on an on-chain sketch mismatch; history is
        /// append-only, never overwritten), then either open the next
        /// attempt (`Retrying` semantics, leader rotated via the attempt
        /// bump) or close the round when attempts are exhausted.
        fn fail_attempt(
            task_id: TaskId,
            state: RoundStateOf<T>,
            now: BlockNumberFor<T>,
            failure: RoundPhase,
        ) -> DispatchResult {
            AttemptHistory::<T>::try_mutate(task_id, state.round_id, |history| {
                history
                    .try_push(AttemptRecordOf::<T> {
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        reached_phase: state.phase,
                        final_phase: failure,
                        opened_at: state.opened_at,
                        closed_at: now,
                    })
                    .map_err(|_| Error::<T>::TooManyAttempts)
            })?;

            // Retry first: NEW attempt, fresh Open state, deterministically
            // rotated leader. Nothing of the failed attempt's progress is
            // resumed — a takeover leader restarts the pipeline (workers
            // retransmit idempotently; their commitments are already on
            // chain). If no retry is possible — attempts exhausted, no
            // bonded aggregator remains (M4 eviction), or the task left the
            // Assigned state — the round closes instead of wedging.
            if state.attempt < T::MaxAttemptsPerRound::get() {
                let next_attempt = state.attempt.saturating_add(1);
                if Self::open_round(task_id, state.round_id, next_attempt, now).is_ok() {
                    if let Some(new_state) = Rounds::<T>::get(task_id) {
                        Self::deposit_event(Event::RoundRetrying {
                            task_id,
                            round_id: new_state.round_id,
                            new_attempt: new_state.attempt,
                            new_leader: new_state.leader,
                        });
                    }
                    return Ok(());
                }
            }

            {
                // No retry possible: the round closes without an aggregate.
                RoundOutcomes::<T>::insert(
                    task_id,
                    state.round_id,
                    RoundOutcomeOf::<T> {
                        round_id: state.round_id,
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        phase: RoundPhase::Closed,
                        proposal: None,
                        finalized_at: None,
                        settled_at: None,
                        ended_at: now,
                        // A Closed round never advanced an epoch.
                        task_epoch: None,
                        // ... and produced no accountable checkpoint to
                        // evaluate a loss delta against.
                        loss_report: None,
                    },
                );
                let mut closed = state;
                closed.phase = RoundPhase::Closed;
                closed.ended_at = Some(now);
                let (round_id, attempts) = (closed.round_id, closed.attempt);
                Rounds::<T>::insert(task_id, closed);
                Self::deposit_event(Event::RoundClosed {
                    task_id,
                    round_id,
                    attempts,
                });
                Ok(())
            }
        }

        /// Finality-gated round randomness (M7, closes the M2 TODO):
        ///
        /// ```text
        /// seed = blake2_256(SCALE(
        ///     "FLCHAIN-ROUND-SEED-V2",
        ///     FL_PROTOCOL_VERSION,
        ///     task_id, round_id, attempt,
        ///     RoundContext::hash(shard 0),     // full round domain
        ///     block_hash(now - max(SeedFinalityLagBlocks, 1)),
        /// ))
        /// ```
        ///
        /// The entropy block is `SeedFinalityLagBlocks` deep, so with GRANDPA
        /// live it is (heuristically) final and cannot be swapped by the
        /// author who includes `finalize_seed`. Folding the `RoundContext`
        /// binds the seed to protocol version, genesis hash, model hash,
        /// params id and verification profile in addition to the
        /// task/round/attempt triple. Deterministic given chain state.
        fn derive_round_seed(task_id: TaskId, round_id: RoundId, attempt: u32) -> [u8; 32] {
            let current = <frame_system::Pallet<T>>::block_number();
            let lag: BlockNumberFor<T> = T::SeedFinalityLagBlocks::get().max(1).into();
            let height = current.saturating_sub(lag);
            let lagged_hash = <frame_system::Pallet<T>>::block_hash(height);
            let ctx_hash = Self::round_context(task_id, 0)
                .map(|ctx| ctx.hash())
                .unwrap_or_default();
            (
                b"FLCHAIN-ROUND-SEED-V2".as_slice(),
                T::FlProtocolVersion::get(),
                task_id,
                round_id,
                attempt,
                ctx_hash,
                lagged_hash.as_ref().to_vec(),
            )
                .using_encoded(sp_io::hashing::blake2_256)
        }
    }
}
