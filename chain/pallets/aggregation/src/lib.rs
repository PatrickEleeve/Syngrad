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
//! * **Per-shard rounds (spec 21).** Round state is keyed `(task_id,
//!   shard_index)` so every model shard runs its own concurrent round state
//!   machine (leader, seed, openings, attestation). The pre-spec-21
//!   task-scoped extrinsics remain at their original call indices and
//!   operate on shard 0; `*_shard` variants at new indices take an explicit
//!   `shard_index`. The task training epoch advances behind an all-shards
//!   barrier: every shard that opened a round in the current epoch
//!   ([`EpochActiveShards`]) must finalize ([`EpochShardProgress`]) before
//!   `advance_task_epoch_unchecked` fires — single-shard tasks (only shard 0
//!   active) advance immediately, exactly the pre-spec-21 behaviour. The
//!   executable twin of these semantics is
//!   `flchain_fl.chain_client.InMemoryChainClient` (per-shard rounds
//!   phase 3); testnet reset, no storage migration.

#![cfg_attr(not(feature = "std"), no_std)]
// FRAME generics make some closure return types inherently verbose.
#![allow(clippy::type_complexity)]

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
#[cfg(test)]
mod tests;

pub mod binding;
pub mod weights;
pub use weights::WeightInfo;
pub mod alignment;
pub mod robust;
mod types;

pub use binding::{
    AGGREGATE_SKETCH_DOMAIN, COORDINATE_DOMAIN, OPENING_SEED_DOMAIN, SignedCoordinate,
    aggregate_sketch_hash, coordinate_leaf_payload, derive_opening_seed, derive_signed_coordinates,
    verify_coordinate_opening,
};
pub use pallet::*;
pub use types::{
    AggregateProposalData, AggregatorSlashReason, AttemptRecordData, CONFLICT_EVIDENCE_DOMAIN,
    CoordinateOpeningData, OpeningRecordData, PROPOSAL_BINDING_DOMAIN, RECEIPT_DOMAIN,
    RECEIPT_SCOPE_CHUNK, RECEIPT_SCOPE_OPENING, RECEIPT_V3_DOMAIN, RECEIPT_V6_COMPLETION_INDEX,
    ROUND_CONTEXT_DOMAIN, RoundChallengeEvidence, RoundContext, RoundId, RoundOutcomeData,
    RoundPhase, RoundStateData, ShardIndex,
};

use frame_support::BoundedVec;
use sp_std::vec::Vec;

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
    /// FL protocol-v4 Merkle root of the exact masked upload chunks. `None`
    /// for historical V2 commitments whose stored vector metadata predates
    /// the payload-root requirement. This provider DTO is never SCALE-stored;
    /// adding the read-only field does not change pallet storage layout.
    pub payload_root: Option<[u8; 32]>,
    /// SHA-256 of the complete ordered masked-vector payload. This is copied
    /// from the verified FlPow commitment through the runtime adapter and is
    /// never SCALE-stored by this pallet. Protocol-6 completion receipts bind
    /// this value so one accepted chunk cannot masquerade as a complete
    /// upload.
    pub masked_payload_hash: [u8; 32],
}

/// Source of verified V2 gradient commitments for a `(task, epoch)`. Wired
/// to the fl-pow pallet's `VerifiedCommitments` in the runtime.
pub trait V2CommitmentProvider<AccountId> {
    fn verified_v2_commitments(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
    ) -> sp_std::vec::Vec<V2CommitmentInfo<AccountId>>;

    /// Unique shard ids that have at least one verified V2 commitment in the
    /// epoch. Runtime adapters should override this with a lightweight
    /// presence index; the default preserves source compatibility by deriving
    /// the set from the full commitment records.
    fn verified_v2_commitment_shards(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
    ) -> sp_std::vec::Vec<ShardIndex> {
        let mut shards = sp_std::vec::Vec::new();
        for info in Self::verified_v2_commitments(task_id, epoch) {
            if !shards.contains(&info.shard_index) {
                shards.push(info.shard_index);
            }
        }
        shards
    }
}

impl<AccountId> V2CommitmentProvider<AccountId> for () {
    fn verified_v2_commitments(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
    ) -> sp_std::vec::Vec<V2CommitmentInfo<AccountId>> {
        sp_std::vec::Vec::new()
    }

    fn verified_v2_commitment_shards(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
    ) -> sp_std::vec::Vec<ShardIndex> {
        sp_std::vec::Vec::new()
    }
}

/// Statistical suspicion requests evidence; it never identifies an offender.
/// `verdict` is final (after challenge), None means pending/unverifiable.
pub trait AnomalyAuditProvider<AccountId> {
    fn request(
        task: flchain_task_registry::TaskId,
        epoch: u32,
        shard: ShardIndex,
        worker: &AccountId,
    ) -> bool;
    fn verdict(
        task: flchain_task_registry::TaskId,
        epoch: u32,
        shard: ShardIndex,
        worker: &AccountId,
    ) -> Option<bool>;
}
impl<AccountId> AnomalyAuditProvider<AccountId> for () {
    fn request(_: flchain_task_registry::TaskId, _: u32, _: ShardIndex, _: &AccountId) -> bool {
        false
    }
    fn verdict(
        _: flchain_task_registry::TaskId,
        _: u32,
        _: ShardIndex,
        _: &AccountId,
    ) -> Option<bool> {
        None
    }
}

/// Sink for on-chain sketch-verification outcomes (M3). Written ONLY when a
/// round actually finalizes, so a failed attempt can never leave a rewards
/// latch behind for a worker the retry dropped.
pub trait SketchStatusNotifier<AccountId> {
    fn note_sketch_verified(task_id: flchain_task_registry::TaskId, epoch: u32, worker: &AccountId);
}

impl<AccountId> SketchStatusNotifier<AccountId> for () {
    fn note_sketch_verified(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
    ) {
    }
}

/// Source of the round-attestation committee (M4): the active DPoS delegate
/// set doubles as the verifier committee during early testnets, mirroring
/// fl-pow's `AuditCommitteeProvider` (wired in the runtime; no crate
/// dependency in either direction).
pub trait AttestationCommitteeProvider<AccountId> {
    fn is_member(who: &AccountId) -> bool;
    fn member_count() -> u32;
    /// The full active roster. Used to snapshot committee membership into
    /// `RoundAttestationRoster` at round open so a mid-round session
    /// rotation cannot shift eligibility or the quorum denominator
    /// mid-attestation (spec 45).
    fn members() -> Vec<AccountId>;
}

impl<AccountId> AttestationCommitteeProvider<AccountId> for () {
    fn is_member(_who: &AccountId) -> bool {
        false
    }
    fn member_count() -> u32 {
        0
    }
    fn members() -> Vec<AccountId> {
        Vec::new()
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

#[allow(clippy::too_many_arguments)]
fn receipt_digest_v3_encoded_worker(
    protocol_version: u32,
    encoded_worker: &[u8],
    task_id: flchain_task_registry::TaskId,
    shard_index: ShardIndex,
    round_id: RoundId,
    attempt: u32,
    scope: u8,
    payload_root: &[u8; 32],
    chunk_index: u32,
    chunk_hash: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = sp_std::vec::Vec::with_capacity(
        RECEIPT_V3_DOMAIN.len() + 4 + encoded_worker.len() + 8 + 2 + 4 + 4 + 1 + 32 + 4 + 32,
    );
    preimage.extend_from_slice(RECEIPT_V3_DOMAIN);
    preimage.extend_from_slice(&protocol_version.to_le_bytes());
    preimage.extend_from_slice(encoded_worker);
    preimage.extend_from_slice(&task_id.to_le_bytes());
    preimage.extend_from_slice(&shard_index.to_le_bytes());
    preimage.extend_from_slice(&round_id.to_le_bytes());
    preimage.extend_from_slice(&attempt.to_le_bytes());
    preimage.push(scope);
    preimage.extend_from_slice(payload_root);
    preimage.extend_from_slice(&chunk_index.to_le_bytes());
    preimage.extend_from_slice(chunk_hash);
    sp_io::hashing::blake2_256(&preimage)
}

/// Exact cross-language FL protocol-v4 receipt digest for a production
/// 32-byte worker public key.
///
/// Unlike the generic pallet-associated wrapper used by mock runtimes, this
/// public helper's worker input is statically fixed to 32 bytes and therefore
/// has exactly the Python `receipt_digest_v3` wire layout on every caller.
#[allow(clippy::too_many_arguments)]
pub fn receipt_digest_v3(
    protocol_version: u32,
    worker_pubkey: &[u8; 32],
    task_id: flchain_task_registry::TaskId,
    shard_index: ShardIndex,
    round_id: RoundId,
    attempt: u32,
    scope: u8,
    payload_root: &[u8; 32],
    chunk_index: u32,
    chunk_hash: &[u8; 32],
) -> [u8; 32] {
    receipt_digest_v3_encoded_worker(
        protocol_version,
        worker_pubkey,
        task_id,
        shard_index,
        round_id,
        attempt,
        scope,
        payload_root,
        chunk_index,
        chunk_hash,
    )
}

#[frame_support::pallet]
pub mod pallet {
    use codec::Encode;
    use flchain_task_registry::{TaskId, TaskStatus, VerificationProfile};
    use frame_support::pallet_prelude::*;
    use frame_support::traits::{ConstU32, Contains};
    use frame_system::pallet_prelude::*;

    use crate::weights::WeightInfo;
    use sp_runtime::traits::{SaturatedConversion, Saturating, Zero};
    use sp_std::vec::Vec;

    use super::{
        AggregateProposalOf, AnomalyAuditProvider, AttemptRecordOf, AttestationCommitteeProvider,
        CidOf, CoordinateOpeningOf, LeaderSignatureVerifier, OpeningRecordOf, RoundContext,
        RoundId, RoundOutcomeOf, RoundPhase, RoundStateData, RoundStateOf, ShardIndex,
        SketchStatusNotifier, V2CommitmentInfo, V2CommitmentProvider, binding,
    };
    use crate::types::{
        AggregatorSlashReason, CONFLICT_EVIDENCE_DOMAIN, PROPOSAL_BINDING_DOMAIN, RECEIPT_DOMAIN,
        RECEIPT_SCOPE_CHUNK, RECEIPT_SCOPE_OPENING, RECEIPT_V6_COMPLETION_INDEX,
        RoundChallengeEvidence,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        /// FL application-protocol version (the runtime's
        /// `FL_PROTOCOL_VERSION`), bound into every `RoundContext`.
        #[pallet::constant]
        type FlProtocolVersion: Get<u32>;
        type AnomalyAudit: AnomalyAuditProvider<Self::AccountId>;
        /// Whether unpaid reward contributions still need this epoch's alignment.
        type RewardAlignmentRetention: frame_support::traits::Contains<(TaskId, u32)>;
        #[pallet::constant]
        type AnomalyAuditTimeoutBlocks: Get<u32>;

        /// Maximum attempts per round before the round is `Closed`. Also the
        /// bound of the per-round attempt-history vector.
        #[pallet::constant]
        type MaxAttemptsPerRound: Get<u32>;

        /// Blocks a round attempt gets in each live phase before the
        /// permissionless crank may time it out. Every successful phase
        /// transition resets the deadline to `now + PhaseTimeoutBlocks`.
        #[pallet::constant]
        type PhaseTimeoutBlocks: Get<u32>;

        /// Committee loss reports stay accepted for this many blocks after
        /// `finalized_at`, regardless of when the permissionless
        /// `settle_round` runs. Without this, anyone could call
        /// `settle_round` immediately after finalization and close the
        /// reporting window before committee members submitted — forcing
        /// `loss_report: None` and a neutral performance factor.
        #[pallet::constant]
        type LossReportWindowBlocks: Get<u32>;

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

        /// Worst-case `RoundOpenings` prefix length cleared on a timeout
        /// retry. Must be `>= max(MaxRoundParticipants,
        /// fl-pow::MaxVerifiedCommitmentsPerTask)` so a crank never
        /// under-weighs or strands leftover openings if those caps diverge.
        #[pallet::constant]
        type MaxOpeningsClear: Get<u32>;

        /// S5: capacity of the per-(task, epoch) alignment ledger.
        /// It holds one entry per (shard, worker) for EVERY shard of a
        /// multi-shard task, so it must scale with the participant cap × the
        /// max number of shards per task — not with `MaxRoundParticipants`
        /// alone (a single-shard cap would silently drop later shards' scores
        /// once the vector fills).
        #[pallet::constant]
        type MaxAlignmentEntriesPerEpoch: Get<u32>;

        /// S6a: deviation multiple for the robust outlier statistic, ×100
        /// (`350` = 3.5·MAD). Integer because the runtime has no floats.
        #[pallet::constant]
        type OutlierTauX100: Get<u32>;

        /// S6a: a worker is flagged once more than this fraction (basis
        /// points) of the opened coordinates are outliers. A single large
        /// coordinate is normal; a majority of them is not.
        #[pallet::constant]
        type OutlierCoordBudgetBps: Get<u16>;

        /// S6a: floor on MAD, in basis points of the coordinate's median
        /// absolute value. Without it a coordinate where participants agree
        /// exactly gives an infinite z for anyone differing at all.
        #[pallet::constant]
        type OutlierMadFloorBps: Get<u16>;

        /// S6a: minimum cohort for the robust statistic to run at all.
        /// Median/MAD are not estimators on 2–4 samples, and a small cohort
        /// is exactly where one honest worker looks like an outlier.
        #[pallet::constant]
        type MinRobustCohort: Get<u32>;

        /// S5: per-coordinate clamp for the alignment score, ×100 of the
        /// cohort's median absolute opened value. Without it one enormous
        /// coordinate decides the whole score — noisy for honest workers and
        /// a cheap lever for a dishonest one.
        #[pallet::constant]
        type AlignmentCapX100: Get<u32>;

        /// Verified V2 commitments per `(task, epoch)` — wired to the fl-pow
        /// pallet in the runtime.
        type CommitmentSource: V2CommitmentProvider<Self::AccountId>;

        /// Receives per-worker `Verified` sketch statuses when a V2.1
        /// round's on-chain sketch check passes — wired to the rewards
        /// pallet in the runtime.
        type SketchStatus: SketchStatusNotifier<Self::AccountId>;

        // === M4: attestation quorum, challenges & slashing ===

        /// Upper bound on the snapshotted attestation committee roster.
        /// Sized above `MaxActiveDelegates` so a snapshot can never
        /// silently truncate the committee.
        #[pallet::constant]
        type MaxAttestationCommitteeSize: Get<u32>;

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

        // === Per-shard rounds (spec 21) ===

        /// Upper bound on distinct shards that may run rounds for one task
        /// (bounds the epoch-barrier shard vectors [`EpochActiveShards`] /
        /// [`EpochShardProgress`]). Must cover the largest planned
        /// `num_shards` (8 for the 70B pipeline target) with headroom.
        #[pallet::constant]
        type MaxTaskShards: Get<u32>;

        /// Extrinsic weights (hand-tuned conservative bounds today;
        /// benchmark-generated on target hardware later — see
        /// `weights.rs` and `docs/BENCHMARKING.md`).
        type WeightInfo: crate::weights::WeightInfo;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// S5 alignment-ledger SCALE layout changed this release: entries
    /// went from `(AccountId, i32)` pairs to `(ShardIndex, AccountId, i32)`
    /// triples. A chain upgrading with existing entries would mis-decode the
    /// old bytes as the new triple, so version 1 clears the ledger — alignment
    /// is per-epoch ephemeral score data, safe to drop.
    pub(crate) const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    /// Keys cleared per block while dropping the pre-triple alignment ledger;
    /// tests use a tighter bound so the cursor path is exercised.
    #[cfg(not(test))]
    const ALIGNMENT_MIGRATE_LIMIT: u32 = 64;
    #[cfg(test)]
    const ALIGNMENT_MIGRATE_LIMIT: u32 = 2;

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_runtime_upgrade() -> Weight {
            Self::migrate_round_alignment_batch()
        }

        fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
            Self::migrate_round_alignment_batch()
        }
    }

    /// Live (or most recent terminal) round state per `(task, shard)`
    /// (per-shard rounds, spec 21; shard 0 = legacy task-scoped round).
    #[pallet::storage]
    #[pallet::getter(fn rounds)]
    pub type Rounds<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        RoundStateOf<T>,
    >;

    /// Failed attempts of each shard round, preserved (never overwritten)
    /// and bounded by `MaxAttemptsPerRound`.
    #[pallet::storage]
    #[pallet::getter(fn attempt_history)]
    pub type AttemptHistory<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, RoundId>,
        ),
        BoundedVec<AttemptRecordOf<T>, T::MaxAttemptsPerRound>,
        ValueQuery,
    >;

    /// Terminal record per shard round (`Finalized`/`Settled` with the
    /// winning proposal, or `Closed`). Pruned permissionlessly after the
    /// retention window.
    #[pallet::storage]
    #[pallet::getter(fn round_outcomes)]
    pub type RoundOutcomes<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, RoundId>,
        ),
        RoundOutcomeOf<T>,
    >;

    /// Canonical checkpoint pointer per `(task, shard)`: (round that
    /// produced it, CID). Updated ONLY when the shard's round reaches
    /// `Finalized`.
    #[pallet::storage]
    #[pallet::getter(fn canonical_checkpoint)]
    pub type CanonicalCheckpoint<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        (RoundId, CidOf<T>),
    >;

    /// Task-epoch → finalized-round index: `(task_id, epoch) ->
    /// [(shard_index, round_id), ...]` — EVERY shard round that finalized
    /// for training epoch `epoch` (i.e. `task.epoch` at finalize time; the
    /// barrier-completing finalize advanced the task into `epoch + 1`).
    /// Written ONLY when the all-shards barrier completes — for
    /// single-shard tasks that is every `Finalized` round with a one-entry
    /// list, exactly the pre-spec-21 behaviour. Consumed by the rewards
    /// pallet's `RoundFinalizedProvider` settlement gate and the
    /// cross-shard `epoch_round_loss_delta` aggregation (spec 22). Each
    /// shard entry is dropped when its producing round is pruned; the KEY
    /// is retained (possibly as an empty list) so
    /// [`Pallet::is_epoch_round_finalized`] stays true after the last
    /// producing round is reclaimed. Removing the key would make a later
    /// reward crank treat the epoch as never-finalized and slash honest
    /// V2 workers for `MissingSketchOpening`.
    #[pallet::storage]
    #[pallet::getter(fn finalized_epoch_rounds)]
    pub type FinalizedEpochRounds<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        u32,
        BoundedVec<(ShardIndex, RoundId), T::MaxTaskShards>,
    >;

    /// Shards expected to finalize a round for a given training epoch — the
    /// epoch barrier's expectation side (per-shard rounds, spec 21; keyed by
    /// `(task, epoch)` since spec 23).
    ///
    /// Populated two ways: `open_round` registers its shard under the task's
    /// CURRENT epoch, and barrier completion CARRIES FORWARD the set that
    /// just finalized into the next epoch. The carry-forward is what makes
    /// the barrier sound: without it, a shard that opened and finalized the
    /// next epoch's round before its siblings had even opened theirs would
    /// find itself the only registered shard and complete the barrier alone,
    /// advancing `task.epoch` past an epoch the other shards never
    /// contributed to (silent cross-epoch reward mis-bucketing).
    ///
    /// Liveness note: a shard that permanently stops producing rounds
    /// therefore holds its task's epoch back. That is inherent to an
    /// all-shards barrier — shard membership is fixed by the task's shard
    /// assignments, so a live task's shards do not come and go — and it
    /// fails visibly (the epoch stops advancing) rather than silently
    /// mis-accounting.
    #[pallet::storage]
    #[pallet::getter(fn epoch_active_shards)]
    pub type EpochActiveShards<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        u32,
        BoundedVec<ShardIndex, T::MaxTaskShards>,
        ValueQuery,
    >;

    /// Shard rounds that finalized for a given training epoch — the
    /// barrier's progress side, carrying each shard's finalized `round_id`
    /// so barrier completion can index the WHOLE epoch into
    /// [`FinalizedEpochRounds`] (spec 22). Keyed by `(task, epoch)` since
    /// spec 23 and removed together with [`EpochActiveShards`] for that
    /// epoch when the barrier completes.
    #[pallet::storage]
    #[pallet::getter(fn epoch_shard_progress)]
    pub type EpochShardProgress<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        u32,
        BoundedVec<(ShardIndex, RoundId), T::MaxTaskShards>,
        ValueQuery,
    >;

    /// Snapshotted task-completion drain status:
    /// `(drain_epoch, had_verified_commitments, terminal_failure)`.
    ///
    /// Written transactionally by [`Pallet::begin_completion_drain`] from
    /// task-registry's completion-request observer. Together with
    /// [`CompletionDrainPendingShards`] it makes the completion and rewards
    /// guards O(1) instead of re-decoding proof-bearing commitments for every
    /// recipient. A live request with no matching status fails closed:
    /// completion remains blocked and rewards cannot infer terminal failure.
    #[pallet::storage]
    #[pallet::getter(fn completion_drain_status)]
    pub type CompletionDrainStatus<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, (u32, bool, bool), OptionQuery>;

    /// Shards whose pre-request aggregation work is not yet terminal in the
    /// snapshotted drain epoch. The key is removed on task completion; an
    /// empty stored vector while the request is live means aggregation is
    /// drained. Capacity and every request-time scan are bounded by
    /// `MaxTaskShards`.
    #[pallet::storage]
    #[pallet::getter(fn completion_drain_pending_shards)]
    pub type CompletionDrainPendingShards<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        TaskId,
        BoundedVec<ShardIndex, T::MaxTaskShards>,
        ValueQuery,
    >;

    /// Verified V2.1 coordinate openings for the shard's CURRENT round
    /// attempt, per worker. Written by `submit_openings` (which verifies the
    /// Merkle paths against the worker's committed `update_root` before
    /// storing anything); cleared whenever a new attempt or round opens.
    #[pallet::storage]
    #[pallet::getter(fn round_openings)]
    pub type RoundOpenings<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        OpeningRecordOf<T>,
    >;

    /// Legacy verdict cache. Spec52 writes only an EMPTY set after a clean
    /// statistic or final all-member PASS. An absent entry is unscored or
    /// awaiting evidence; callers must also inspect the round phase.
    /// Statistical labels never become individual exclusion permissions.
    #[pallet::storage]
    #[pallet::getter(fn round_excluded)]
    pub type RoundExcluded<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        BoundedVec<T::AccountId, T::MaxRoundParticipants>,
    >;

    /// Frozen cohort awaiting evidence. Never an exclusion/penalty list.
    #[pallet::storage]
    #[pallet::getter(fn round_audit_pending)]
    pub type RoundAuditPending<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        bool,
        ValueQuery,
    >;

    /// Aborted evidence gate for a task epoch. Barrier release is not a
    /// successful aggregate: rewards must abstain without sketch-missing slashes.
    #[pallet::storage]
    #[pallet::getter(fn aborted_audit_epoch)]
    pub type AbortedAuditEpochs<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, u32, bool, ValueQuery>;

    /// S5: per-worker leave-one-out alignment (bps, ±10_000) for the round
    /// attempt, keyed `(task, epoch)` so settlement can read it after the
    /// round's per-shard state has been cleared. `prune_round` does not
    /// remove this map; rewards settlement consumes it.
    ///
    /// This is what gives the α = 0.6 reward term individual information.
    /// Before it, every worker in a task/epoch carried the identical
    /// committee-median round loss delta, so a free-rider submitting a
    /// well-formed near-zero update earned the same as real work.
    ///
    /// Entries carry the shard index: one entry per (worker, shard), so a
    /// worker on several shards of a multi-shard task keeps a distinct score
    /// per shard instead of later shards overwriting earlier ones.
    #[pallet::storage]
    #[pallet::getter(fn round_alignment)]
    pub type RoundAlignment<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        u32, // epoch
        BoundedVec<(ShardIndex, T::AccountId, i32), T::MaxAlignmentEntriesPerEpoch>,
        ValueQuery,
    >;

    /// Cursor of the in-flight v0→v1 `RoundAlignment` prefix clear.
    /// Absent once [`STORAGE_VERSION`] is current.
    #[pallet::storage]
    pub(crate) type RoundAlignmentMigrateCursor<T: Config> =
        StorageValue<_, BoundedVec<u8, ConstU32<512>>, OptionQuery>;

    /// Participant set frozen at `close_openings` (workers whose openings
    /// verified; dropped workers excluded) for the shard's current round
    /// attempt. The on-chain sketch-consistency check in `propose_aggregate`
    /// sums exactly these workers' contributions.
    #[pallet::storage]
    #[pallet::getter(fn round_participants)]
    pub type RoundParticipants<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        BoundedVec<T::AccountId, T::MaxRoundParticipants>,
        OptionQuery,
    >;

    /// Attestation votes for the shard's CURRENT round attempt (M4): each
    /// committee member's `(voter, approve)` pair, bound to the attempt's
    /// canonical proposal binding hash at vote time. Cleared whenever a new
    /// attempt or round opens and when the vote resolves.
    #[pallet::storage]
    #[pallet::getter(fn attestation_votes)]
    pub type AttestationVotes<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        BoundedVec<(T::AccountId, bool), T::MaxAttestationVotes>,
        ValueQuery,
    >;

    /// Committee roster snapshotted at round open (spec 45): attestation
    /// votes and loss reports for `(task, shard, round)` are checked against
    /// THIS set, not the live delegate set, so a session rotation inside the
    /// attestation window can neither add voters nor move the quorum
    /// denominator mid-round. Removed when the round's outcome is archived.
    #[pallet::storage]
    #[pallet::getter(fn round_attestation_roster)]
    pub type RoundAttestationRoster<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, RoundId>,
        ),
        BoundedVec<T::AccountId, T::MaxAttestationCommitteeSize>,
        OptionQuery,
    >;

    /// One accepted conflicting-proposal challenge per round attempt
    /// (double-jeopardy guard): `(round_id, attempt)` of the last accepted
    /// conflict claim for the `(task, shard)`.
    #[pallet::storage]
    pub type ConflictClaims<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        ShardIndex,
        (RoundId, u32),
        OptionQuery,
    >;

    /// One accepted selective-omission challenge per (worker, round attempt)
    /// (double-jeopardy guard): `(round_id, attempt)` of the last accepted
    /// omission claim for that worker on the `(task, shard)`.
    #[pallet::storage]
    pub type OmissionClaims<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        (RoundId, u32),
        OptionQuery,
    >;

    /// Per-task round cadence override (`target_round_interval_blocks`).
    /// Absent ⇒ `Config::DefaultRoundIntervalBlocks`.
    #[pallet::storage]
    #[pallet::getter(fn round_interval)]
    pub type RoundInterval<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, u32, OptionQuery>;

    /// Committee loss-delta reports per (task, shard, round) — spec 14:
    /// bounded `(reporter, loss_delta_milli)` list from `report_round_loss`.
    /// The MEDIAN of the reports is what lands in the round outcome. Cleared
    /// when a new attempt of the round opens (the reports bind to the
    /// attempt's proposed checkpoint) and by `prune_round`.
    #[pallet::storage]
    #[pallet::getter(fn round_loss_reports)]
    pub type RoundLossReports<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, RoundId>,
        ),
        BoundedVec<(T::AccountId, i32), T::MaxAttestationVotes>,
        ValueQuery,
    >;

    /// The validation-set hash the round's loss reports are bound to,
    /// fixed by the FIRST accepted report (spec 14). Later reports must
    /// match or are rejected (`ValidationSetMismatch`) — the median is only
    /// meaningful over one pinned validation set.
    #[pallet::storage]
    pub type RoundLossValidationSet<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, TaskId>,
            NMapKey<Blake2_128Concat, ShardIndex>,
            NMapKey<Blake2_128Concat, RoundId>,
        ),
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
        /// bridge.
        ///
        /// The runtime now wires `Config::AllowUnattestedFinalize =
        /// ConstBool<false>` (Invariant), so OMITTING the field yields the strict
        /// production posture; dev/local chain specs explicitly set this
        /// `true`. Production patches should still set it **false explicitly**
        /// so the posture is self-documenting and survives any future default
        /// flip — `scripts/check_prod_spec.py` fails on an absent flag for
        /// exactly this reason.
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
        /// round after the cadence interval). `shard_index` is the model
        /// shard the round aggregates (0 for legacy single-shard rounds;
        /// same for every round event below — spec 21).
        RoundOpened {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
            phase_deadline: BlockNumberFor<T>,
        },
        CommitsClosed {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
        },
        SeedFinalized {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            seed: [u8; 32],
        },
        AggregateProposed {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
        },
        /// The round finalized; the canonical checkpoint pointer was updated.
        RoundFinalized {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            unattested: bool,
        },
        RoundSettled {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        },
        /// A live attempt missed its phase deadline and was archived.
        RoundTimedOut {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            reached_phase: RoundPhase,
        },
        /// A new attempt was opened after a timeout (leader rotated).
        RoundRetrying {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            new_attempt: u32,
            new_leader: T::AccountId,
        },
        /// The round exhausted its attempts and closed without an aggregate.
        RoundClosed {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempts: u32,
        },
        RoundPruned {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        },
        /// The all-shards epoch barrier completed: every shard that opened a
        /// round in training epoch `epoch` finalized, and the task advanced
        /// into `epoch + 1` (spec 21).
        EpochBarrierCompleted {
            task_id: TaskId,
            epoch: u32,
            shards: u32,
        },
        RoundIntervalSet {
            task_id: TaskId,
            interval_blocks: u32,
        },
        // (`RoundIntervalSet` and `PausedSet` stay shard-agnostic: the
        // cadence override is per task and the pause is chain-global.)
        /// The M8 governance emergency pause flag was set (`paused`) by
        /// Root/governance. While paused the round cadence is frozen (see
        /// [`Paused`]).
        PausedSet { paused: bool },
        /// A worker's V2.1 coordinate openings verified against its
        /// committed `update_root` at the seed-derived coordinates.
        OpeningSubmitted {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            worker: T::AccountId,
            opened_coords: u32,
        },
        /// Statistical telemetry only. The legacy `excluded` field counts
        /// flags; a nonzero count starts cohort-wide audits, not exclusions.
        /// `applicable = false` is unscored and must never mean "honest".
        RoundOutliersScored {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            applicable: bool,
            excluded: u32,
            cohort: u32,
        },
        RoundOpeningsVerified {
            task_id: TaskId,
            shard_index: ShardIndex,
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
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            expected_sketch_hash: [u8; 32],
            proposed_sketch_hash: [u8; 32],
        },
        /// A committee member attested the current round proposal (M4).
        RoundAttested {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            voter: T::AccountId,
            approve: bool,
        },
        /// The attestation committee rejected the proposal by quorum; the
        /// attempt was archived as `Challenged` and the leader slashed.
        AttestationRejected {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
        },
        /// A `submit_round_challenge` was accepted: the evidence verified
        /// on-chain and the leader was slashed.
        RoundChallengeAccepted {
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            challenger: T::AccountId,
            reason: AggregatorSlashReason,
        },
        /// A committee member reported a round loss delta (spec 14); the
        /// stored round-outcome value is the running MEDIAN of all reports.
        RoundLossReported {
            task_id: TaskId,
            shard_index: ShardIndex,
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
            shard_index: ShardIndex,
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
        /// The requested shard index does not exist in the task's model
        /// partition (`shard_index < task.model.num_shards`).
        UnknownShard,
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
        /// The checkpoint content id is empty. The actual checkpoint
        /// CONTENT is not verifiable on-chain (see `propose_aggregate`) —
        /// this is a declared trust boundary the committee audits off-chain —
        /// but an empty id is never a valid pointer and is rejected outright.
        CheckpointCidEmpty,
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
        /// The commitment's `vector_len` is below the task's `sketch_dim`.
        /// A first submitter must not be able to pin the attempt's
        /// coordinate space to a degenerate vector length (Invariant); the
        /// opened-coordinate count is `min(sketch_dim, vector_len)`, so a
        /// `vector_len < sketch_dim` would shrink the sketch audit below the
        /// task-admission floor (`MIN_V2_SKETCH_DIM`).
        VectorLenTooSmall,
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
        /// More distinct shards opened rounds this epoch than
        /// `MaxTaskShards` can track (spec 21 epoch barrier).
        TooManyActiveShards,
        /// Invariant: this shard already finalized the current training
        /// epoch's round and the all-shards barrier is still waiting on a
        /// sibling shard, so its next round cannot open yet. Transient —
        /// the crank succeeds once the barrier completes.
        EpochBarrierPending,
        /// The task is closing and this opening would not drain an already
        /// verified contribution or retry its current live round.
        TaskCompletionPending,
        /// No verified current-epoch contribution. Bootstrap opening may
        /// substitute a complete assigned cohort, but closing commits may not.
        ShardWithoutCommitments,
        DataAvailabilityCommitmentRequired,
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
        ///
        /// Task-scoped legacy form: operates on shard 0. Per-shard rounds
        /// use [`Call::crank_round_shard`] (same for every task-scoped call
        /// below and its `*_shard` twin — spec 21).
        #[pallet::call_index(0)]
        #[pallet::weight(<T as Config>::WeightInfo::crank_round(T::MaxOpeningsClear::get()).saturating_add(Pallet::<T>::bootstrap_weight()))]
        pub fn crank_round(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::do_crank_round(origin, task_id, 0)
        }

        /// Leader-only: close the commitment window (`Open` → `CommitClosed`).
        #[pallet::call_index(1)]
        #[pallet::weight(<T as Config>::WeightInfo::close_commits())]
        pub fn close_commits(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::do_close_commits(origin, task_id, 0)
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
        #[pallet::weight(<T as Config>::WeightInfo::finalize_seed())]
        pub fn finalize_seed(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::do_finalize_seed(origin, task_id, 0)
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
        #[pallet::weight(<T as Config>::WeightInfo::propose_aggregate())]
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
            Self::do_propose_aggregate(
                origin,
                task_id,
                0,
                participant_root,
                transcript_root,
                aggregate_sketch_hash,
                checkpoint_cid,
                da_manifest_hash,
            )
        }

        /// LEGACY dev bridge (`Attesting` → `Finalized`), superseded by M4
        /// committee attestation (`attest_round`). Gated behind the
        /// genesis-configurable [`AllowUnattested`] flag — dev chains only;
        /// production chain specs MUST set `allow_unattested_finalize:
        /// false` (viable since spec 13: the verifier sidecar +
        /// `attest_round` are the real finalization path).
        #[pallet::call_index(4)]
        #[pallet::weight(<T as Config>::WeightInfo::finalize_unattested())]
        pub fn finalize_unattested(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::do_finalize_unattested(origin, task_id, 0)
        }

        /// Permissionless bookkeeping: mark a `Finalized` round outcome as
        /// `Settled` (rewards for the round have been accounted; the
        /// retention clock for pruning starts from round distance, not from
        /// settlement time).
        #[pallet::call_index(5)]
        #[pallet::weight(<T as Config>::WeightInfo::settle_round())]
        pub fn settle_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            Self::do_settle_round(origin, task_id, 0, round_id)
        }

        /// Prune one old round's outcome + attempt history. Permissionless
        /// once the retention window elapsed (`round_id + RetentionRounds <=
        /// current round`); Root may prune earlier in emergencies. Only
        /// `Settled` or `Closed` rounds are prunable, and never the task's
        /// current round. The canonical checkpoint pointer holds its own CID
        /// copy and is unaffected.
        #[pallet::call_index(6)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_round())]
        pub fn prune_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            Self::do_prune_round(origin, task_id, 0, round_id)
        }

        /// Set the task's round cadence (`target_round_interval_blocks`).
        /// Task creator or Root only.
        #[pallet::call_index(7)]
        #[pallet::weight(<T as Config>::WeightInfo::set_round_interval())]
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
        /// vector_len)` distinct signed indices (Invariant requires
        /// `vector_len >= sketch_dim`, so this is exactly `sketch_dim`).
        /// Entry `k` of `openings`
        /// must open derived coordinate `k`: its Merkle path is verified
        /// against the worker's committed `update_root` (the leaf embeds
        /// the derived index, so an opening of any other coordinate fails),
        /// and `|value|` must not exceed the task's
        /// `max_l2_norm_quantized`. Only fully-verified opening sets are
        /// stored (as the worker's sketch contribution `sign_k * value_k`).
        #[pallet::call_index(8)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_openings(openings.len() as u32))]
        pub fn submit_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            openings: BoundedVec<CoordinateOpeningOf<T>, T::MaxOpenedCoords>,
        ) -> DispatchResult {
            Self::do_submit_openings(origin, task_id, 0, openings)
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
        #[pallet::weight(<T as Config>::WeightInfo::close_openings())]
        pub fn close_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            dropped: Vec<T::AccountId>,
        ) -> DispatchResult {
            Self::do_close_openings(origin, task_id, 0, dropped)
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
        #[pallet::weight(<T as Config>::WeightInfo::attest_round())]
        pub fn attest_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            proposal_hash: [u8; 32],
            approve: bool,
        ) -> DispatchResult {
            Self::do_attest_round(origin, task_id, 0, proposal_hash, approve)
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
        /// * [`RoundChallengeEvidence::SelectiveOmissionV3`]: the additive
        ///   FL protocol-v4 form, binding the receipt to its exact payload
        ///   Merkle root and protocol version (see
        ///   [`crate::RECEIPT_V3_DOMAIN`]). Protocol 6 accepts this form only
        ///   with [`crate::RECEIPT_V6_COMPLETION_INDEX`], the committed full
        ///   masked-payload hash, and the worker's exact current-attempt
        ///   opening. Historical unversioned evidence is rejected in v6.
        #[pallet::call_index(11)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_round_challenge())]
        pub fn submit_round_challenge(
            origin: OriginFor<T>,
            task_id: TaskId,
            evidence: RoundChallengeEvidence<T::AccountId>,
        ) -> DispatchResult {
            Self::do_submit_round_challenge(origin, task_id, 0, evidence)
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
        ///   into the worker-local payout performance factor.
        #[pallet::call_index(12)]
        #[pallet::weight(<T as Config>::WeightInfo::report_round_loss())]
        pub fn report_round_loss(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
            loss_delta_milli: i32,
            validation_set_hash: [u8; 32],
        ) -> DispatchResult {
            Self::do_report_round_loss(
                origin,
                task_id,
                0,
                round_id,
                loss_delta_milli,
                validation_set_hash,
            )
        }

        /// M8 governance emergency pause. Root/governance sets the round-cadence
        /// pause flag ([`Paused`]): when `true`, `crank_round` opens no new round
        /// or attempt, so no fresh training round can start; already-live rounds
        /// still `settle_round` / `prune_round`. This is the rollback-safety
        /// control — pause, roll the runtime back (or resolve an incident), then
        /// unpause. Idempotent (setting the current value re-emits the event).
        #[pallet::call_index(13)]
        #[pallet::weight(<T as Config>::WeightInfo::set_paused())]
        pub fn set_paused(origin: OriginFor<T>, paused: bool) -> DispatchResult {
            ensure_root(origin)?;
            Paused::<T>::put(paused);
            Self::deposit_event(Event::PausedSet { paused });
            Ok(())
        }

        // === Per-shard rounds (spec 21): shard-explicit call variants =====
        //
        // Same semantics as the task-scoped calls above, with the round
        // selected by `(task_id, shard_index)` instead of implicitly shard 0.
        // `*_shard(task, 0, ..)` and the legacy call are the SAME code path.

        /// [`Call::crank_round`] for an explicit shard.
        #[pallet::call_index(14)]
        #[pallet::weight(<T as Config>::WeightInfo::crank_round(T::MaxOpeningsClear::get()).saturating_add(Pallet::<T>::bootstrap_weight()))]
        pub fn crank_round_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            Self::do_crank_round(origin, task_id, shard_index)
        }

        /// [`Call::close_commits`] for an explicit shard.
        #[pallet::call_index(15)]
        #[pallet::weight(<T as Config>::WeightInfo::close_commits())]
        pub fn close_commits_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            Self::do_close_commits(origin, task_id, shard_index)
        }

        /// [`Call::finalize_seed`] for an explicit shard.
        #[pallet::call_index(16)]
        #[pallet::weight(<T as Config>::WeightInfo::finalize_seed())]
        pub fn finalize_seed_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            Self::do_finalize_seed(origin, task_id, shard_index)
        }

        /// [`Call::propose_aggregate`] for an explicit shard.
        #[pallet::call_index(17)]
        #[pallet::weight(<T as Config>::WeightInfo::propose_aggregate())]
        #[allow(clippy::too_many_arguments)]
        pub fn propose_aggregate_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            participant_root: [u8; 32],
            transcript_root: [u8; 32],
            aggregate_sketch_hash: [u8; 32],
            checkpoint_cid: Vec<u8>,
            da_manifest_hash: [u8; 32],
        ) -> DispatchResult {
            Self::do_propose_aggregate(
                origin,
                task_id,
                shard_index,
                participant_root,
                transcript_root,
                aggregate_sketch_hash,
                checkpoint_cid,
                da_manifest_hash,
            )
        }

        /// [`Call::finalize_unattested`] for an explicit shard.
        #[pallet::call_index(18)]
        #[pallet::weight(<T as Config>::WeightInfo::finalize_unattested())]
        pub fn finalize_unattested_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            Self::do_finalize_unattested(origin, task_id, shard_index)
        }

        /// [`Call::settle_round`] for an explicit shard.
        #[pallet::call_index(19)]
        #[pallet::weight(<T as Config>::WeightInfo::settle_round())]
        pub fn settle_round_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        ) -> DispatchResult {
            Self::do_settle_round(origin, task_id, shard_index, round_id)
        }

        /// [`Call::prune_round`] for an explicit shard.
        #[pallet::call_index(20)]
        #[pallet::weight(<T as Config>::WeightInfo::prune_round())]
        pub fn prune_round_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        ) -> DispatchResult {
            Self::do_prune_round(origin, task_id, shard_index, round_id)
        }

        /// [`Call::submit_openings`] for an explicit shard. The caller must
        /// hold a verified V2.1 commitment for THIS shard (a commitment for
        /// another shard is `NotRoundParticipant`).
        #[pallet::call_index(21)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_openings(openings.len() as u32))]
        pub fn submit_openings_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            openings: BoundedVec<CoordinateOpeningOf<T>, T::MaxOpenedCoords>,
        ) -> DispatchResult {
            Self::do_submit_openings(origin, task_id, shard_index, openings)
        }

        /// [`Call::close_openings`] for an explicit shard. Only THIS shard's
        /// verified commitments must open or be dropped.
        #[pallet::call_index(22)]
        #[pallet::weight(<T as Config>::WeightInfo::close_openings())]
        pub fn close_openings_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            dropped: Vec<T::AccountId>,
        ) -> DispatchResult {
            Self::do_close_openings(origin, task_id, shard_index, dropped)
        }

        /// [`Call::attest_round`] for an explicit shard.
        #[pallet::call_index(23)]
        #[pallet::weight(<T as Config>::WeightInfo::attest_round())]
        pub fn attest_round_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            proposal_hash: [u8; 32],
            approve: bool,
        ) -> DispatchResult {
            Self::do_attest_round(origin, task_id, shard_index, proposal_hash, approve)
        }

        /// [`Call::submit_round_challenge`] for an explicit shard.
        #[pallet::call_index(24)]
        #[pallet::weight(<T as Config>::WeightInfo::submit_round_challenge())]
        pub fn submit_round_challenge_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            evidence: RoundChallengeEvidence<T::AccountId>,
        ) -> DispatchResult {
            Self::do_submit_round_challenge(origin, task_id, shard_index, evidence)
        }

        /// [`Call::report_round_loss`] for an explicit shard.
        #[pallet::call_index(25)]
        #[pallet::weight(<T as Config>::WeightInfo::report_round_loss())]
        pub fn report_round_loss_shard(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            loss_delta_milli: i32,
            validation_set_hash: [u8; 32],
        ) -> DispatchResult {
            Self::do_report_round_loss(
                origin,
                task_id,
                shard_index,
                round_id,
                loss_delta_milli,
                validation_set_hash,
            )
        }
    }

    impl<T: Config> Pallet<T> {
        /// Visit at most [`ALIGNMENT_MIGRATE_LIMIT`] `RoundAlignment` keys
        /// One batch rewrites legacy `(AccountId, i32)` pairs as shard-0
        /// triples; undecodable values are deleted.
        pub(crate) fn migrate_round_alignment_batch() -> Weight {
            if StorageVersion::get::<Pallet<T>>() >= STORAGE_VERSION {
                return Weight::zero();
            }
            use codec::Decode;
            use frame_support::storage::StoragePrefixedMap;
            let prefix = RoundAlignment::<T>::final_prefix();
            let mut previous: Vec<u8> = RoundAlignmentMigrateCursor::<T>::get()
                .map(|cursor| cursor.into_inner())
                .unwrap_or_else(|| prefix.to_vec());
            let mut visited = 0u32;
            let mut writes = 0u32;
            let mut reads = 2u64;
            let mut finished = false;
            while visited < ALIGNMENT_MIGRATE_LIMIT {
                match sp_io::storage::next_key(&previous) {
                    Some(next) if next.starts_with(&prefix) => {
                        visited = visited.saturating_add(1);
                        reads = reads.saturating_add(1);
                        if let Some(raw) = frame_support::storage::unhashed::get_raw(&next) {
                            reads = reads.saturating_add(1);
                            let already_new = BoundedVec::<
                                (ShardIndex, T::AccountId, i32),
                                T::MaxAlignmentEntriesPerEpoch,
                            >::decode(&mut &raw[..])
                            .is_ok();
                            if !already_new {
                                if let Ok(legacy) = BoundedVec::<
                                    (T::AccountId, i32),
                                    T::MaxAlignmentEntriesPerEpoch,
                                >::decode(
                                    &mut &raw[..]
                                ) {
                                    let migrated = BoundedVec::<
                                        (ShardIndex, T::AccountId, i32),
                                        T::MaxAlignmentEntriesPerEpoch,
                                    >::truncate_from(
                                        legacy
                                            .into_inner()
                                            .into_iter()
                                            .map(|(account, score)| (0, account, score))
                                            .collect::<Vec<_>>(),
                                    );
                                    frame_support::storage::unhashed::put(&next, &migrated);
                                    writes = writes.saturating_add(1);
                                } else {
                                    frame_support::storage::unhashed::kill(&next);
                                    writes = writes.saturating_add(1);
                                }
                            }
                        }
                        previous = next;
                    }
                    _ => {
                        finished = true;
                        break;
                    }
                }
            }
            if finished {
                RoundAlignmentMigrateCursor::<T>::kill();
                STORAGE_VERSION.put::<Pallet<T>>();
            } else if let Ok(cursor) = BoundedVec::<u8, ConstU32<512>>::try_from(previous) {
                RoundAlignmentMigrateCursor::<T>::put(cursor);
            }
            T::DbWeight::get()
                .reads_writes(reads, u64::from(writes).saturating_add(2))
                .saturating_add(Weight::from_parts(10_000, 0))
        }

        /// Body of `crank_round` / `crank_round_shard`.
        fn do_crank_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();
            if let Some(state) = Rounds::<T>::get(task_id, shard_index)
                && state.phase.is_live()
                && RoundAuditPending::<T>::get(task_id, shard_index)
            {
                return Self::resolve_anomaly_audit(task_id, shard_index, state);
            }

            // M8 emergency pause: freeze the round cadence. Every remaining
            // `crank_round` path either opens Round 1, opens the next round,
            // or archives a timed-out attempt and opens a retry — all of which
            // create a new round or a new attempt. Refuse those while paused;
            // `resolve_anomaly_audit` above and `settle_round` / `prune_round`
            // remain available so an in-flight round still drains.
            ensure!(!Paused::<T>::get(), Error::<T>::Paused);

            let Some(state) = Rounds::<T>::get(task_id, shard_index) else {
                // Round cadence entry point: auto-open Round 1 for Assigned
                // V2 tasks.
                return Self::open_round(task_id, shard_index, 1, 1, now);
            };
            if state.phase.is_live() {
                ensure!(now > state.phase_deadline, Error::<T>::DeadlineNotReached);
                Self::deposit_event(Event::RoundTimedOut {
                    task_id,
                    shard_index,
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
                // spec 45: a leader cannot mint a participant set — when no
                // worker submitted an opening for this attempt AND the
                // shard's cohort actually required the openings path (at
                // least one V2.1 commitment), `close_openings` has nothing
                // it could include, so the timeout is worker-side silence,
                // not leader withholding. Slashing a blameless leader here
                // would let an empty cohort bleed the whole aggregator set
                // at fee cost. A pure-V2.0 cohort never needed openings at
                // all — its leader could still have driven the round and
                // keeps the withholding slash. (`RoundOpenings` persists
                // within an attempt: entries are only cleared by
                // `open_round`'s prefix clear, so "empty" provably means
                // zero submissions this attempt.)
                let attempt_had_openings = RoundOpenings::<T>::iter_prefix((task_id, shard_index))
                    .next()
                    .is_some();
                let infos = flchain_task_registry::Pallet::<T>::tasks(task_id)
                    .map(|task| Self::shard_commitments(task_id, task.epoch, shard_index))
                    .unwrap_or_default();
                let openings_required = infos.iter().any(|info| info.vector_len.is_some());
                let evidence_round = RoundAuditPending::<T>::contains_key(task_id, shard_index);
                if evidence_round
                    && let Some(task) = flchain_task_registry::Pallet::<T>::tasks(task_id)
                {
                    AbortedAuditEpochs::<T>::insert(task_id, task.epoch, true);
                }
                if !evidence_round
                    && (attempt_had_openings || (!infos.is_empty() && !openings_required))
                {
                    Self::slash_leader(
                        task_id,
                        shard_index,
                        &state,
                        AggregatorSlashReason::Withholding,
                        T::WithholdingSlashBps::get(),
                    );
                }
                return Self::fail_attempt(task_id, shard_index, state, now, failure);
            }

            // Terminal phase: open the next round once the cadence interval
            // has elapsed AND this task's epoch barrier has cleared.
            let ended_at = state.ended_at.unwrap_or(state.phase_deadline);
            let interval: BlockNumberFor<T> = Self::round_interval_blocks(task_id).saturated_into();
            ensure!(
                now >= ended_at.saturating_add(interval),
                Error::<T>::IntervalNotElapsed
            );
            // Invariant: a shard may not start its next round while the
            // current epoch's all-shards barrier is still waiting on a
            // sibling. Without this gate a fast shard runs a full round
            // ahead, and its finalization lands against the wrong training
            // epoch — the aggregate is still correct, but the epoch's
            // reward bucket and loss index are not.
            ensure!(
                !Self::epoch_barrier_pending(task_id, shard_index),
                Error::<T>::EpochBarrierPending
            );
            let next_round = state
                .round_id
                .checked_add(1)
                .ok_or(Error::<T>::RoundOverflow)?;
            Self::open_round(task_id, shard_index, next_round, 1, now)
        }

        /// Body of `close_commits` / `close_commits_shard`.
        fn do_close_commits(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            let (_, mut state) =
                Self::ensure_leader_in_phase(origin, task_id, shard_index, RoundPhase::Open)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                T::CommitmentSource::verified_v2_commitment_shards(task_id, task.epoch)
                    .contains(&shard_index),
                Error::<T>::ShardWithoutCommitments
            );
            Self::advance_phase(&mut state, RoundPhase::CommitClosed);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, shard_index, state);
            Self::deposit_event(Event::CommitsClosed {
                task_id,
                shard_index,
                round_id,
                attempt,
            });
            Ok(())
        }

        /// Body of `finalize_seed` / `finalize_seed_shard`.
        fn do_finalize_seed(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            let (_, mut state) = Self::ensure_leader_in_phase(
                origin,
                task_id,
                shard_index,
                RoundPhase::CommitClosed,
            )?;
            // LOW-2 (documented, bounded weakening): the seed derives from
            // `block_hash(now - SeedFinalityLagBlocks)` evaluated at the
            // moment THIS extrinsic runs, and the leader chooses that moment
            // anywhere inside the CommitClosed window. The leader therefore
            // can grind over the lagged block hashes in that window (a
            // handful of choices, all finality-lagged, so not swappable by a
            // reorg) to pick the seed most favourable to its own position,
            // then commit openings against it. Binding the seed to a height
            // fixed at `close_commits` would merely move the same grind
            // window earlier (the leader also chooses when to close
            // commits), so — short of a beacon not controlled by the leader —
            // the weakening is inherent and bounded; it is accepted and
            // documented here rather than papered over.
            let seed = Self::derive_round_seed(task_id, shard_index, state.round_id, state.attempt);
            state.seed = Some(seed);
            Self::advance_phase(&mut state, RoundPhase::SeedFinalized);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, shard_index, state);
            Self::deposit_event(Event::SeedFinalized {
                task_id,
                shard_index,
                round_id,
                attempt,
                seed,
            });
            Ok(())
        }

        /// Body of `propose_aggregate` / `propose_aggregate_shard`.
        #[allow(clippy::too_many_arguments)]
        fn do_propose_aggregate(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            participant_root: [u8; 32],
            transcript_root: [u8; 32],
            aggregate_sketch_hash: [u8; 32],
            checkpoint_cid: Vec<u8>,
            da_manifest_hash: [u8; 32],
        ) -> DispatchResult {
            let leader = ensure_signed(origin)?;
            let mut state =
                Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(leader == state.leader, Error::<T>::NotRoundLeader);
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;

            ensure!(
                !RoundAuditPending::<T>::get(task_id, shard_index),
                Error::<T>::PhaseMismatch
            );
            let v21 = match state.phase {
                RoundPhase::OpeningsVerified => true,
                RoundPhase::SeedFinalized => {
                    // Legacy V2.0 skip requires at least one participant; an
                    // empty round must not finalize a checkpoint.
                    let infos = Self::shard_commitments(task_id, task.epoch, shard_index);
                    ensure!(
                        infos.iter().any(|info| info.vector_len.is_none()),
                        Error::<T>::OpeningsRequired
                    );
                    false
                }
                _ => return Err(Error::<T>::PhaseMismatch.into()),
            };

            if v21 {
                let participants = RoundParticipants::<T>::get(task_id, shard_index)
                    .ok_or(Error::<T>::PhaseMismatch)?;
                let mut total: Vec<i128> = Vec::new();
                for worker in participants.iter() {
                    let record = RoundOpenings::<T>::get((task_id, shard_index, worker))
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
                        shard_index,
                        round_id,
                        attempt,
                        expected_sketch_hash: expected,
                        proposed_sketch_hash: aggregate_sketch_hash,
                    });
                    Self::slash_leader(
                        task_id,
                        shard_index,
                        &state,
                        AggregatorSlashReason::WrongAggregate,
                        T::WrongAggregateSlashBps::get(),
                    );
                    return Self::fail_attempt(
                        task_id,
                        shard_index,
                        state,
                        now,
                        RoundPhase::Challenged,
                    );
                }
            }

            // LOW-3: the checkpoint pointer is opaque to the chain — the
            // actual checkpoint content lives off-chain (IPFS/etc.) and is
            // only auditable by the attestation committee against the
            // proposal hash. This is an explicit trust boundary; the
            // on-chain validation here is limited to a length floor and the
            // `MaxCheckpointCidLen` cap below.
            ensure!(
                AllowUnattested::<T>::get() || da_manifest_hash != [0; 32],
                Error::<T>::DataAvailabilityCommitmentRequired
            );
            ensure!(!checkpoint_cid.is_empty(), Error::<T>::CheckpointCidEmpty);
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
            Rounds::<T>::insert(task_id, shard_index, state);
            Self::deposit_event(Event::AggregateProposed {
                task_id,
                shard_index,
                round_id,
                attempt,
                leader,
            });
            Ok(())
        }

        /// Body of `finalize_unattested` / `finalize_unattested_shard`.
        fn do_finalize_unattested(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            ensure!(
                AllowUnattested::<T>::get(),
                Error::<T>::UnattestedFinalizeDisabled
            );
            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::Attesting,
                Error::<T>::PhaseMismatch
            );
            Self::do_finalize_round(task_id, shard_index, state, true)
        }

        /// Body of `settle_round` / `settle_round_shard`.
        fn do_settle_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();
            RoundOutcomes::<T>::try_mutate(
                (task_id, shard_index, round_id),
                |maybe| -> DispatchResult {
                    let outcome = maybe.as_mut().ok_or(Error::<T>::RoundOutcomeNotFound)?;
                    ensure!(
                        outcome.phase == RoundPhase::Finalized,
                        Error::<T>::RoundNotFinalized
                    );
                    ensure!(outcome.settled_at.is_none(), Error::<T>::AlreadySettled);
                    outcome.phase = RoundPhase::Settled;
                    outcome.settled_at = Some(now);
                    Ok(())
                },
            )?;
            // Keep the live state's phase in sync when the settled round is
            // still the shard's most recent round.
            Rounds::<T>::mutate(task_id, shard_index, |maybe| {
                if let Some(state) = maybe
                    && state.round_id == round_id
                    && state.phase == RoundPhase::Finalized
                {
                    state.phase = RoundPhase::Settled;
                }
            });
            Self::deposit_event(Event::RoundSettled {
                task_id,
                shard_index,
                round_id,
            });
            Ok(())
        }

        /// Body of `prune_round` / `prune_round_shard`.
        fn do_prune_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        ) -> DispatchResult {
            let is_root = ensure_root(origin.clone()).is_ok();
            if !is_root {
                ensure_signed(origin)?;
            }
            let current =
                Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(round_id != current.round_id, Error::<T>::RoundStillCurrent);
            let outcome = RoundOutcomes::<T>::get((task_id, shard_index, round_id))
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
                // Keep finalized round outcomes and loss-report storage alive
                // until `LossReportWindowBlocks` elapses so a signed prune
                // cannot starve late-but-in-window committee loss reports.
                if let Some(finalized_at) = outcome.finalized_at {
                    let now = <frame_system::Pallet<T>>::block_number();
                    ensure!(
                        now > finalized_at.saturating_add(T::LossReportWindowBlocks::get().into()),
                        Error::<T>::RetentionNotElapsed
                    );
                }
            }
            RoundOutcomes::<T>::remove((task_id, shard_index, round_id));
            AttemptHistory::<T>::remove((task_id, shard_index, round_id));
            RoundLossReports::<T>::remove((task_id, shard_index, round_id));
            RoundLossValidationSet::<T>::remove((task_id, shard_index, round_id));
            RoundAttestationRoster::<T>::remove((task_id, shard_index, round_id));
            if let Some(epoch) = outcome.task_epoch
                && !T::RewardAlignmentRetention::contains(&(task_id, epoch))
            {
                Self::consume_round_alignment(task_id, epoch);
            }
            // Drop THIS shard round's entry from the epoch index (other
            // shards' rounds share the epoch's list). Keep the key even
            // when the list becomes empty: a missing key means "this
            // epoch never finalized", which would make a later reward
            // crank slash MissingSketchOpening.
            if let Some(epoch) = outcome.task_epoch
                && let Some(mut entries) = FinalizedEpochRounds::<T>::get(task_id, epoch)
                && entries.contains(&(shard_index, round_id))
            {
                entries.retain(|entry| *entry != (shard_index, round_id));
                FinalizedEpochRounds::<T>::insert(task_id, epoch, entries);
            }
            Self::deposit_event(Event::RoundPruned {
                task_id,
                shard_index,
                round_id,
            });
            Ok(())
        }

        /// Body of `submit_openings` / `submit_openings_shard`.
        fn do_submit_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            openings: BoundedVec<CoordinateOpeningOf<T>, T::MaxOpenedCoords>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::SeedFinalized,
                Error::<T>::PhaseMismatch
            );
            // `close_openings` freezes `RoundParticipants` while leaving
            // `state.phase == SeedFinalized` during an anomaly audit. Reject
            // late openings here so a dropped worker cannot insert a
            // current-attempt opening mid-audit and frame an honest leader for
            // selective omission.
            ensure!(
                !RoundAuditPending::<T>::get(task_id, shard_index),
                Error::<T>::PhaseMismatch
            );
            let seed = state.seed.ok_or(Error::<T>::SeedMissing)?;
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            let sketch_config = task.sketch_config.ok_or(Error::<T>::NotSketchTask)?;

            // Per-shard rounds: the worker's commitment must be for THIS
            // shard (for single-shard tasks every commitment is shard 0, so
            // the legacy path is unchanged).
            let infos = Self::shard_commitments(task_id, task.epoch, shard_index);
            let info: V2CommitmentInfo<T::AccountId> = infos
                .into_iter()
                .find(|info| info.worker == who)
                .ok_or(Error::<T>::NotRoundParticipant)?;
            let vector_len = info.vector_len.ok_or(Error::<T>::LegacyCommitment)?;
            ensure!(vector_len > 0, Error::<T>::LegacyCommitment);
            // Invariant: the FIRST stored opening of an attempt fixes the
            // attempt's vector_len (later workers must match or be
            // rejected). A malicious first submitter could otherwise pin the
            // coordinate space to a degenerate vector_len (e.g. 1), shrinking
            // the sketch audit to a handful of coordinates. Requiring the
            // full task `sketch_dim` — itself >= `MIN_V2_SKETCH_DIM` at task
            // creation — keeps the opened-coordinate count at `sketch_dim`
            // for every worker, so the first submission cannot shrink the
            // coordinate space.
            ensure!(
                vector_len >= sketch_config.sketch_dim,
                Error::<T>::VectorLenTooSmall
            );

            // One verified opening set per (worker, round, attempt).
            if let Some(existing) = RoundOpenings::<T>::get((task_id, shard_index, &who)) {
                ensure!(
                    existing.round_id != state.round_id || existing.attempt != state.attempt,
                    Error::<T>::DuplicateOpening
                );
            }
            // Vector-length uniformity across the attempt's openings (the
            // sketch sum is only meaningful over one coordinate space).
            for (_, record) in RoundOpenings::<T>::iter_prefix((task_id, shard_index)) {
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
            // the round-attempt domain (the shard's own context since
            // spec 21) — the worker cannot choose them.
            let ctx = Self::round_context(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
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
                        vector_len as u64,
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
                (task_id, shard_index, &who),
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
                shard_index,
                round_id: state.round_id,
                attempt: state.attempt,
                worker: who,
                opened_coords: count,
            });
            Ok(())
        }

        /// Body of `close_openings` / `close_openings_shard`.
        fn do_close_openings(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            dropped: Vec<T::AccountId>,
        ) -> DispatchResult {
            let (_, mut state) = Self::ensure_leader_in_phase(
                origin,
                task_id,
                shard_index,
                RoundPhase::SeedFinalized,
            )?;
            if RoundAuditPending::<T>::get(task_id, shard_index) {
                return Self::resolve_anomaly_audit(task_id, shard_index, state);
            }
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            // Per-shard rounds: only THIS shard's verified commitments are
            // the round's expected participants.
            let infos = Self::shard_commitments(task_id, task.epoch, shard_index);
            ensure!(!infos.is_empty(), Error::<T>::NoOpeningParticipants);
            ensure!(
                dropped.len() <= infos.len(),
                Error::<T>::UnknownDroppedWorker
            );
            let mut unique_dropped: Vec<T::AccountId> = Vec::with_capacity(dropped.len());
            for account in dropped.iter() {
                ensure!(
                    infos.iter().any(|info| &info.worker == account),
                    Error::<T>::UnknownDroppedWorker
                );
                if !unique_dropped.contains(account) {
                    unique_dropped.push(account.clone());
                }
            }

            let mut included: Vec<T::AccountId> = Vec::with_capacity(infos.len());
            for info in infos.iter() {
                // Every participant must be V2.1: mixed rounds use the
                // legacy skip path instead.
                ensure!(info.vector_len.is_some(), Error::<T>::LegacyCommitment);
                let has_opening = RoundOpenings::<T>::get((task_id, shard_index, &info.worker))
                    .map(|record| {
                        record.round_id == state.round_id && record.attempt == state.attempt
                    })
                    .unwrap_or(false);
                if unique_dropped.contains(&info.worker) {
                    ensure!(!has_opening, Error::<T>::CannotDropOpened);
                } else {
                    ensure!(has_opening, Error::<T>::MissingOpening);
                    // One opening (and one sketch contribution) per ACCOUNT:
                    // an account holding several commitments for one shard
                    // is deduplicated.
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
                (participants.len() as u32, unique_dropped.len() as u32);
            // S6a: score the frozen cohort BEFORE it is stored, so the
            // evidence request and participant set describe the same attempt.
            // `participants` is unchanged regardless of the statistical labels.
            let suspicious =
                Self::score_round_outliers(task_id, shard_index, &participants, &state);
            RoundParticipants::<T>::insert(task_id, shard_index, &participants);
            if suspicious {
                RoundAuditPending::<T>::insert(task_id, shard_index, true);
                // Audit EVERY member: a colluding majority can invert the MAD labels.
                for worker in participants.iter() {
                    let _ = T::AnomalyAudit::request(task_id, task.epoch, shard_index, worker);
                }
                state.phase_deadline = frame_system::Pallet::<T>::block_number()
                    .saturating_add(T::AnomalyAuditTimeoutBlocks::get().saturated_into());
                Rounds::<T>::insert(task_id, shard_index, state);
                return Ok(());
            }

            Self::advance_phase(&mut state, RoundPhase::OpeningsVerified);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, shard_index, state);
            Self::deposit_event(Event::RoundOpeningsVerified {
                task_id,
                shard_index,
                round_id,
                attempt,
                participants: participant_count,
                dropped: dropped_count,
            });
            Ok(())
        }

        /// Permissionless evidence gate. Unavailable evidence never penalizes
        /// the leader or changes any participant's mask recovery permissions.
        fn resolve_anomaly_audit(
            task_id: TaskId,
            shard_index: ShardIndex,
            mut state: RoundStateOf<T>,
        ) -> DispatchResult {
            let now = frame_system::Pallet::<T>::block_number();
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            let participants = RoundParticipants::<T>::get(task_id, shard_index)
                .ok_or(Error::<T>::NoOpeningParticipants)?;
            let verdicts: Vec<_> = participants
                .iter()
                .map(|worker| T::AnomalyAudit::verdict(task_id, task.epoch, shard_index, worker))
                .collect();
            if verdicts.contains(&Some(false)) || now > state.phase_deadline {
                // No statistical slashing, no retry of the same suspect cohort.
                AbortedAuditEpochs::<T>::insert(task_id, task.epoch, true);
                return Self::fail_attempt(task_id, shard_index, state, now, RoundPhase::TimedOut);
            }
            if !verdicts.is_empty() && verdicts.iter().all(|verdict| *verdict == Some(true)) {
                // Retain the false tombstone until the attempt is retired:
                // data-plane timeouts after a long audit are not leader fault.
                RoundAuditPending::<T>::insert(task_id, shard_index, false);
                RoundExcluded::<T>::insert(
                    task_id,
                    shard_index,
                    BoundedVec::<T::AccountId, T::MaxRoundParticipants>::default(),
                );
                Self::advance_phase(&mut state, RoundPhase::OpeningsVerified);
                let (round_id, attempt) = (state.round_id, state.attempt);
                Rounds::<T>::insert(task_id, shard_index, state);
                let mut committed_workers: Vec<T::AccountId> = Vec::new();
                for info in Self::shard_commitments(task_id, task.epoch, shard_index) {
                    if !committed_workers.contains(&info.worker) {
                        committed_workers.push(info.worker);
                    }
                }
                let participant_count = participants.len() as u32;
                let dropped_count =
                    (committed_workers.len() as u32).saturating_sub(participant_count);
                Self::deposit_event(Event::RoundOpeningsVerified {
                    task_id,
                    shard_index,
                    round_id,
                    attempt,
                    participants: participant_count,
                    dropped: dropped_count,
                });
            }
            Ok(())
        }

        /// S5: this worker's leave-one-out alignment for `(task, epoch)`, in
        /// bps, or `None` when the round produced no signal.
        ///
        /// `None` must settle NEUTRAL, not as zero contribution: a round that
        /// never reached the openings phase says nothing about the worker,
        /// and pricing an aggregator failure as free-riding would punish the
        /// wrong party.
        pub fn worker_alignment_bps(
            task_id: TaskId,
            epoch: u32,
            worker: &T::AccountId,
        ) -> Option<i32> {
            // Invariant: a worker can hold one score per shard; settle the
            // average across the shards it contributed to. Single-shard
            // tasks (the common case) have exactly one entry and are
            // unchanged.
            Self::ensure_round_alignment_migrated(task_id, epoch);
            let entries = RoundAlignment::<T>::get(task_id, epoch);
            let mut sum: i64 = 0;
            let mut count: i64 = 0;
            for (_, account, score) in entries.iter() {
                if account == worker {
                    sum = sum.saturating_add(*score as i64);
                    count += 1;
                }
            }
            if count > 0 {
                Some((sum / count) as i32)
            } else {
                None
            }
        }

        /// Drop the S5 scoring record after rewards settlement has read it.
        /// `prune_round` preserves this map while reward liabilities need it.
        pub fn consume_round_alignment(task_id: TaskId, epoch: u32) {
            RoundAlignment::<T>::remove(task_id, epoch);
        }

        /// Rewrite a still-legacy `(AccountId, i32)` value as shard-0
        /// triples before any typed `get`/`mutate`. A live writer that
        /// decoded the old bytes as the new layout would see `ValueQuery`'s
        /// empty default and overwrite unpaid sibling scores.
        pub(crate) fn ensure_round_alignment_migrated(task_id: TaskId, epoch: u32) {
            use codec::Decode;
            let key = RoundAlignment::<T>::hashed_key_for(task_id, epoch);
            let Some(raw) = frame_support::storage::unhashed::get_raw(&key) else {
                return;
            };
            if BoundedVec::<
                (ShardIndex, T::AccountId, i32),
                T::MaxAlignmentEntriesPerEpoch,
            >::decode(&mut &raw[..])
            .is_ok()
            {
                return;
            }
            let Ok(legacy) =
                BoundedVec::<(T::AccountId, i32), T::MaxAlignmentEntriesPerEpoch>::decode(
                    &mut &raw[..],
                )
            else {
                return;
            };
            let migrated = BoundedVec::<
                (ShardIndex, T::AccountId, i32),
                T::MaxAlignmentEntriesPerEpoch,
            >::truncate_from(
                legacy
                    .into_inner()
                    .into_iter()
                    .map(|(account, score)| (0, account, score))
                    .collect::<Vec<_>>(),
            );
            frame_support::storage::unhashed::put(&key, &migrated);
        }

        /// S6a: run the robust statistic over the frozen cohort's opened
        /// coordinates and publish who it flags.
        ///
        /// Labels trigger a whole-cohort evidence gate. They never change
        /// `RoundParticipants` or authorize individual penalties/recovery.
        ///
        /// Best-effort by construction — a cohort too small to estimate a
        /// median leaves `RoundExcluded` ABSENT rather than empty, because
        /// "we could not check" and "we checked and it was clean" must not
        /// look the same to an operator.
        fn score_round_outliers(
            task_id: TaskId,
            shard_index: ShardIndex,
            participants: &[T::AccountId],
            state: &RoundStateOf<T>,
        ) -> bool {
            let params = crate::robust::RobustParams {
                tau_x100: T::OutlierTauX100::get(),
                coord_budget_bps: T::OutlierCoordBudgetBps::get(),
                mad_floor_bps: T::OutlierMadFloorBps::get(),
                min_cohort: T::MinRobustCohort::get(),
            };

            let mut sketches: Vec<Vec<i128>> = Vec::with_capacity(participants.len());
            for worker in participants.iter() {
                match RoundOpenings::<T>::get((task_id, shard_index, worker)) {
                    Some(record) => sketches.push(record.sketch.into_inner()),
                    // Cannot happen — `close_openings` just required an
                    // opening for every included worker — but bailing beats
                    // scoring a cohort with a hole in it.
                    None => return true,
                }
            }
            let borrowed: Vec<&[i128]> = sketches.iter().map(|sketch| sketch.as_slice()).collect();

            // S5: per-worker alignment, recorded for settlement. Unlike the
            // outlier statistic this has NO cohort minimum — a two-worker
            // round still yields a meaningful leave-one-out signal, and
            // withholding it would silently restore the flat per-round score
            // this exists to replace.
            Self::record_alignment(task_id, shard_index, &borrowed, participants);

            let applicable = crate::robust::is_applicable(&borrowed, params);
            let flagged = if applicable {
                crate::robust::excluded_participants(&borrowed, params)
            } else {
                Vec::new()
            };

            let excluded_count = flagged.len() as u32;
            if applicable && flagged.is_empty() {
                RoundExcluded::<T>::insert(
                    task_id,
                    shard_index,
                    BoundedVec::<T::AccountId, T::MaxRoundParticipants>::default(),
                );
            } else {
                RoundExcluded::<T>::remove(task_id, shard_index);
            }

            Self::deposit_event(Event::RoundOutliersScored {
                task_id,
                shard_index,
                round_id: state.round_id,
                attempt: state.attempt,
                applicable,
                excluded: excluded_count,
                cohort: participants.len() as u32,
            });
            !flagged.is_empty()
        }

        /// S5: record each participant's leave-one-out alignment for the
        /// task's CURRENT epoch, merging with whatever other shards already
        /// wrote.
        ///
        /// Keyed by epoch rather than by round attempt because settlement
        /// runs after the per-shard round state is cleared, and a signal
        /// settlement cannot read is a signal that does not exist. Entries
        /// are keyed `(shard_index, worker)`  so a multi-shard task
        /// contributes one entry per worker per shard, and a re-scored shard
        /// replaces ITS OWN entries instead of clobbering a sibling shard's.
        fn record_alignment(
            task_id: TaskId,
            shard_index: ShardIndex,
            sketches: &[&[i128]],
            participants: &[T::AccountId],
        ) {
            let scores = crate::alignment::alignment_bps(sketches, T::AlignmentCapX100::get());
            if scores.len() != participants.len() {
                // Ragged cohort: no scoring is better than a wrong one, since
                // this feeds a payout.
                return;
            }
            let Some(epoch) =
                flchain_task_registry::Pallet::<T>::tasks(task_id).map(|task| task.epoch)
            else {
                return;
            };
            Self::ensure_round_alignment_migrated(task_id, epoch);
            RoundAlignment::<T>::mutate(task_id, epoch, |entries| {
                // Invariant: drop this shard's stale entries from a previously
                // failed attempt before writing the fresh scores, so a score
                // for a worker absent from the CURRENT attempt never survives
                // into settlement. (open_round also clears them as a first
                // line of defence, see Invariant note there.)
                entries.retain(|(shard, _, _)| *shard != shard_index);
                for (worker, score) in participants.iter().zip(scores.iter()) {
                    // The bound (`MaxAlignmentEntriesPerEpoch`) scales with
                    // the participant cap × max shards, so it only binds under
                    // an adversarially crowded multi-shard task; a dropped
                    // entry degrades that worker's S5 signal to neutral.
                    let _ = entries.try_push((shard_index, worker.clone(), *score));
                }
            });
        }

        /// Body of `attest_round` / `attest_round_shard`.
        fn do_attest_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            proposal_hash: [u8; 32],
            approve: bool,
        ) -> DispatchResult {
            let voter = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            // spec 45: vote eligibility comes from the committee snapshotted
            // at round open — a validator rotated in (or out) mid-round does
            // not change who may attest this attempt.
            let roster = RoundAttestationRoster::<T>::get((task_id, shard_index, state.round_id))
                .unwrap_or_default();
            ensure!(roster.contains(&voter), Error::<T>::NotCommitteeMember);
            ensure!(
                state.phase == RoundPhase::Attesting,
                Error::<T>::PhaseMismatch
            );
            let expected = Self::proposal_binding_hash(task_id, shard_index, &state)
                .ok_or(Error::<T>::NoProposal)?;
            ensure!(proposal_hash == expected, Error::<T>::ProposalHashMismatch);

            let votes = AttestationVotes::<T>::try_mutate(
                task_id,
                shard_index,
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
                shard_index,
                round_id: state.round_id,
                attempt: state.attempt,
                voter,
                approve,
            });

            // Threshold: ceil(2c/3) of the committee snapshotted at round
            // open (same rule as fl-pow audit votes). LOW-1: `saturating_mul`
            // keeps `2 * c` from overflowing on a degenerate committee size
            // (a huge saturated threshold then simply can never be reached).
            let members = roster.len().max(1) as u32;
            let threshold = members.saturating_mul(2).div_ceil(3).max(1);
            let approvals = votes.iter().filter(|(_, vote)| *vote).count() as u32;
            let rejections = votes.len() as u32 - approvals;

            if approvals >= threshold {
                AttestationVotes::<T>::remove(task_id, shard_index);
                return Self::do_finalize_round(task_id, shard_index, state, false);
            }
            if rejections >= threshold {
                AttestationVotes::<T>::remove(task_id, shard_index);
                let now = <frame_system::Pallet<T>>::block_number();
                Self::deposit_event(Event::AttestationRejected {
                    task_id,
                    shard_index,
                    round_id: state.round_id,
                    attempt: state.attempt,
                });
                Self::slash_leader(
                    task_id,
                    shard_index,
                    &state,
                    AggregatorSlashReason::WrongAggregate,
                    T::WrongAggregateSlashBps::get(),
                );
                return Self::fail_attempt(
                    task_id,
                    shard_index,
                    state,
                    now,
                    RoundPhase::Challenged,
                );
            }
            Ok(())
        }

        /// Body of `submit_round_challenge` / `submit_round_challenge_shard`.
        fn do_submit_round_challenge(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            evidence: RoundChallengeEvidence<T::AccountId>,
        ) -> DispatchResult {
            let challenger = ensure_signed(origin)?;
            // A pause freezes the cadence for incident response: while the
            // leader cannot crank the round to defend itself, accepting a
            // challenge would slash blind. The round state is frozen anyway,
            // so the evidence cannot go stale — it can be re-filed after
            // unpause.
            ensure!(!Paused::<T>::get(), Error::<T>::Paused);
            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;

            match evidence {
                RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash,
                    signature,
                } => {
                    ensure!(
                        ConflictClaims::<T>::get(task_id, shard_index)
                            != Some((state.round_id, state.attempt)),
                        Error::<T>::ChallengeAlreadyClaimed
                    );
                    let stored = Self::proposal_binding_hash(task_id, shard_index, &state)
                        .ok_or(Error::<T>::NoProposal)?;
                    // The alternative must actually conflict …
                    ensure!(
                        alternative_proposal_hash != stored,
                        Error::<T>::ChallengeInvalid
                    );
                    // … and carry the leader's signature over the
                    // domain-separated evidence digest. Verifying the raw
                    // alternative hash would let any caller replay one of
                    // the leader's everyday receipt signatures (plain
                    // sr25519 over a 32-byte digest) as forged equivocation
                    // evidence; binding the message to this attempt's
                    // RoundContext + the alternative hash closes that hole.
                    let ctx = Self::round_context(task_id, shard_index)
                        .ok_or(Error::<T>::RoundNotFound)?;
                    let evidence_digest =
                        Self::conflict_evidence_digest(&ctx.hash(), &alternative_proposal_hash);
                    ensure!(
                        T::LeaderSignature::verify(&state.leader, &evidence_digest, &signature,),
                        Error::<T>::ChallengeInvalid
                    );
                    ConflictClaims::<T>::insert(
                        task_id,
                        shard_index,
                        (state.round_id, state.attempt),
                    );
                    Self::deposit_event(Event::RoundChallengeAccepted {
                        task_id,
                        shard_index,
                        round_id: state.round_id,
                        attempt: state.attempt,
                        challenger,
                        reason: AggregatorSlashReason::ConflictingProposal,
                    });
                    Self::slash_leader(
                        task_id,
                        shard_index,
                        &state,
                        AggregatorSlashReason::ConflictingProposal,
                        T::ConflictingProposalSlashBps::get(),
                    );
                    if state.phase == RoundPhase::Attesting {
                        AttestationVotes::<T>::remove(task_id, shard_index);
                        let now = <frame_system::Pallet<T>>::block_number();
                        return Self::fail_attempt(
                            task_id,
                            shard_index,
                            state,
                            now,
                            RoundPhase::Challenged,
                        );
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
                    // The unversioned receipt has no way to distinguish a
                    // single accepted chunk/opening from a complete protocol-6
                    // contribution. Accepting it in a v6 round lets a worker
                    // deliberately stop after obtaining the receipt and frame
                    // an honest leader for the resulting mandatory dropout.
                    // Historical runtimes keep their byte-for-byte behavior;
                    // v6 and future protocols must use an explicitly versioned
                    // evidence form.
                    ensure!(
                        T::FlProtocolVersion::get() < 6,
                        Error::<T>::ChallengeInvalid
                    );
                    ensure!(
                        scope == RECEIPT_SCOPE_CHUNK || scope == RECEIPT_SCOPE_OPENING,
                        Error::<T>::InvalidReceiptScope
                    );
                    ensure!(
                        OmissionClaims::<T>::get((task_id, shard_index, &worker))
                            != Some((state.round_id, state.attempt)),
                        Error::<T>::ChallengeAlreadyClaimed
                    );
                    // Omission is only provable once the participant set is
                    // frozen for this attempt.
                    let participants = RoundParticipants::<T>::get(task_id, shard_index)
                        .ok_or(Error::<T>::PhaseMismatch)?;
                    ensure!(
                        !participants.contains(&worker),
                        Error::<T>::ChallengeInvalid
                    );
                    let digest = Self::receipt_digest(
                        &worker,
                        task_id,
                        shard_index,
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
                    OmissionClaims::<T>::insert(
                        (task_id, shard_index, &worker),
                        (state.round_id, state.attempt),
                    );
                    Self::deposit_event(Event::RoundChallengeAccepted {
                        task_id,
                        shard_index,
                        round_id: state.round_id,
                        attempt: state.attempt,
                        challenger,
                        reason: AggregatorSlashReason::SelectiveOmission,
                    });
                    Self::slash_leader(
                        task_id,
                        shard_index,
                        &state,
                        AggregatorSlashReason::SelectiveOmission,
                        T::SelectiveOmissionSlashBps::get(),
                    );
                    Ok(())
                }
                RoundChallengeEvidence::SelectiveOmissionV3 {
                    worker,
                    protocol_version,
                    payload_root,
                    chunk_index,
                    chunk_hash,
                    signature,
                } => {
                    // The version is both signed and required to match the
                    // live round's application protocol. Without this guard,
                    // a leader could mint a syntactically valid V3 receipt
                    // under an unsupported future/legacy interpretation.
                    ensure!(
                        protocol_version == T::FlProtocolVersion::get(),
                        Error::<T>::ChallengeInvalid
                    );
                    ensure!(
                        OmissionClaims::<T>::get((task_id, shard_index, &worker))
                            != Some((state.round_id, state.attempt)),
                        Error::<T>::ChallengeAlreadyClaimed
                    );
                    // As for historical evidence, omission becomes objective
                    // only after the participant set is frozen.
                    let participants = RoundParticipants::<T>::get(task_id, shard_index)
                        .ok_or(Error::<T>::PhaseMismatch)?;
                    ensure!(
                        !participants.contains(&worker),
                        Error::<T>::ChallengeInvalid
                    );

                    // A leader signature proves that the aggregator issued a
                    // receipt, but without this join a worker could present a
                    // correctly signed receipt for an arbitrary, uncommitted
                    // root. Resolve the current task epoch's finalized
                    // commitment and require exactly one matching
                    // (worker, shard) record whose stored payload root equals
                    // the receipt root. Missing legacy roots and impossible
                    // duplicate/equivocating records both fail closed.
                    // Finalizing the last active shard advances `task.epoch`
                    // immediately, while the finalized round remains
                    // challengeable. Prefer the archived round's epoch
                    // snapshot whenever an outcome exists; only a genuinely
                    // live round may fall back to the task's current epoch.
                    // A terminal pre-snapshot/corrupt outcome is
                    // unverifiable and therefore rejected, never joined to a
                    // later epoch's commitment by accident.
                    let outcome = RoundOutcomes::<T>::get((task_id, shard_index, state.round_id));
                    let task_epoch = match outcome {
                        Some(outcome) => {
                            ensure!(
                                outcome.attempt == state.attempt,
                                Error::<T>::ChallengeInvalid
                            );
                            match outcome.task_epoch {
                                Some(epoch) => epoch,
                                None => {
                                    ensure!(state.phase.is_live(), Error::<T>::ChallengeInvalid);
                                    flchain_task_registry::Pallet::<T>::tasks(task_id)
                                        .ok_or(Error::<T>::ChallengeInvalid)?
                                        .epoch
                                }
                            }
                        }
                        None => {
                            ensure!(state.phase.is_live(), Error::<T>::ChallengeInvalid);
                            flchain_task_registry::Pallet::<T>::tasks(task_id)
                                .ok_or(Error::<T>::ChallengeInvalid)?
                                .epoch
                        }
                    };
                    let mut commitments =
                        T::CommitmentSource::verified_v2_commitments(task_id, task_epoch)
                            .into_iter()
                            .filter(|info| {
                                info.shard_index == shard_index && info.worker == worker
                            });
                    let commitment = commitments.next().ok_or(Error::<T>::ChallengeInvalid)?;
                    ensure!(commitments.next().is_none(), Error::<T>::ChallengeInvalid);
                    ensure!(
                        commitment.payload_root == Some(payload_root),
                        Error::<T>::ChallengeInvalid
                    );
                    if protocol_version >= 6 {
                        // Protocol 6 assigns exactly one slashable meaning to
                        // this append-only V3 evidence layout. The sentinel
                        // says `chunk_hash` is the complete ordered masked
                        // payload hash, not the hash of an individual chunk.
                        // Later FL protocols (>= 6, including v14) inherit this
                        // completion-receipt layout while the exact equality
                        // check above (`protocol_version == T::FlProtocolVersion::get()`)
                        // still rejects stale or future-version receipts.
                        ensure!(
                            chunk_index == RECEIPT_V6_COMPLETION_INDEX,
                            Error::<T>::ChallengeInvalid
                        );
                        ensure!(
                            chunk_hash.iter().any(|byte| *byte != 0)
                                && commitment.masked_payload_hash == chunk_hash,
                            Error::<T>::ChallengeInvalid
                        );

                        // A complete off-chain upload is not enough: a worker
                        // could obtain that receipt and intentionally withhold
                        // its worker-signed on-chain opening, forcing the leader
                        // to list it as dropped. Join the exact current-attempt
                        // opening before a slash is possible. `close_openings`
                        // normally makes this conjunction (opened yet omitted)
                        // unreachable, which is the desired fail-safe property.
                        let opening = RoundOpenings::<T>::get((task_id, shard_index, &worker))
                            .ok_or(Error::<T>::ChallengeInvalid)?;
                        ensure!(
                            opening.round_id == state.round_id
                                && opening.attempt == state.attempt
                                && opening.shard_index == shard_index
                                && commitment.vector_len == Some(opening.vector_len),
                            Error::<T>::ChallengeInvalid
                        );
                    }
                    let digest = Self::receipt_digest_v3(
                        protocol_version,
                        &worker,
                        task_id,
                        shard_index,
                        state.round_id,
                        state.attempt,
                        RECEIPT_SCOPE_CHUNK,
                        &payload_root,
                        chunk_index,
                        &chunk_hash,
                    );
                    ensure!(
                        T::LeaderSignature::verify(&state.leader, &digest, &signature),
                        Error::<T>::ChallengeInvalid
                    );
                    OmissionClaims::<T>::insert(
                        (task_id, shard_index, &worker),
                        (state.round_id, state.attempt),
                    );
                    Self::deposit_event(Event::RoundChallengeAccepted {
                        task_id,
                        shard_index,
                        round_id: state.round_id,
                        attempt: state.attempt,
                        challenger,
                        reason: AggregatorSlashReason::SelectiveOmission,
                    });
                    Self::slash_leader(
                        task_id,
                        shard_index,
                        &state,
                        AggregatorSlashReason::SelectiveOmission,
                        T::SelectiveOmissionSlashBps::get(),
                    );
                    Ok(())
                }
            }
        }

        /// Body of `report_round_loss` / `report_round_loss_shard`.
        fn do_report_round_loss(
            origin: OriginFor<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            loss_delta_milli: i32,
            validation_set_hash: [u8; 32],
        ) -> DispatchResult {
            let reporter = ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();

            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            let live_attesting = state.round_id == round_id && state.phase == RoundPhase::Attesting;
            // Reports are accepted for `LossReportWindowBlocks` after
            // finalization even if a `settle_round` already ran: settling is
            // permissionless, so letting it close the window would let anyone
            // starve the committee's report and force `loss_report: None`.
            let outcome = RoundOutcomes::<T>::get((task_id, shard_index, round_id));
            let within_window = outcome
                .as_ref()
                .and_then(|outcome| {
                    matches!(outcome.phase, RoundPhase::Finalized | RoundPhase::Settled)
                        .then_some(outcome.finalized_at)
                        .flatten()
                })
                .map(|finalized_at| {
                    now <= finalized_at.saturating_add(T::LossReportWindowBlocks::get().into())
                })
                .unwrap_or(false);
            ensure!(
                live_attesting || within_window,
                Error::<T>::LossReportWindowClosed
            );
            // spec 45: same roster snapshot as attestation — rotation during
            // the window must not change who may report on this round.
            let roster = RoundAttestationRoster::<T>::get((task_id, shard_index, round_id))
                .unwrap_or_default();
            ensure!(roster.contains(&reporter), Error::<T>::NotCommitteeMember);

            match RoundLossValidationSet::<T>::get((task_id, shard_index, round_id)) {
                Some(pinned) => ensure!(
                    pinned == validation_set_hash,
                    Error::<T>::ValidationSetMismatch
                ),
                None => RoundLossValidationSet::<T>::insert(
                    (task_id, shard_index, round_id),
                    validation_set_hash,
                ),
            }

            RoundLossReports::<T>::try_mutate(
                (task_id, shard_index, round_id),
                |reports| -> DispatchResult {
                    ensure!(
                        !reports.iter().any(|(who, _)| who == &reporter),
                        Error::<T>::DuplicateLossReport
                    );
                    reports
                        .try_push((reporter.clone(), loss_delta_milli))
                        .map_err(|_| Error::<T>::TooManyLossReports)?;
                    Ok(())
                },
            )?;

            // Fold the running median into an already-recorded outcome
            // immediately (Finalized or Settled — a late-but-in-window report
            // still updates what reward settlement will read); for a live
            // Attesting round the fold happens in `do_finalize_round`.
            // A report was just pushed, so the median exists; the fallback
            // (this report's own value) keeps the runtime panic-free.
            let median =
                Self::round_loss_median(task_id, shard_index, round_id).unwrap_or(loss_delta_milli);
            if within_window {
                RoundOutcomes::<T>::mutate((task_id, shard_index, round_id), |maybe| {
                    if let Some(outcome) = maybe {
                        outcome.loss_report = Some((median, validation_set_hash));
                    }
                });
            }

            Self::deposit_event(Event::RoundLossReported {
                task_id,
                shard_index,
                round_id,
                reporter,
                loss_delta_milli,
                median_loss_delta_milli: median,
            });
            Ok(())
        }

        /// This shard's verified V2 commitments for a task epoch: the
        /// commitment source filtered to `shard_index` (per-shard rounds,
        /// spec 21 — for single-shard tasks every commitment carries shard 0
        /// and the filter is a no-op).
        fn shard_commitments(
            task_id: TaskId,
            epoch: u32,
            shard_index: ShardIndex,
        ) -> Vec<V2CommitmentInfo<T::AccountId>> {
            T::CommitmentSource::verified_v2_commitments(task_id, epoch)
                .into_iter()
                .filter(|info| info.shard_index == shard_index)
                .collect()
        }

        /// Deterministic leader for (task, shard, round, attempt): hash-based
        /// base index over the ordered bonded-aggregator registry, shifted by
        /// `attempt - 1` so every retry rotates to the next candidate.
        /// Replaces task-registry's `selected_aggregator` +
        /// `rotate_aggregator` (rotation is now the attempt bump). Shard 0
        /// keeps the pre-spec-21 V2 seed domain (bit-identical leader
        /// schedule for single-shard tasks); other shards fold the shard
        /// index under a V3 domain, so different shards (usually) elect
        /// different leaders.
        pub fn round_leader(
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
        ) -> Option<T::AccountId> {
            let list = flchain_task_registry::AggregatorList::<T>::get();
            if list.is_empty() {
                return None;
            }
            let seed = if shard_index == 0 {
                (b"FLCHAIN-AGG-LEADER-V2".as_slice(), task_id, round_id)
                    .using_encoded(sp_io::hashing::blake2_256)
            } else {
                (
                    b"FLCHAIN-AGG-LEADER-V3".as_slice(),
                    task_id,
                    shard_index,
                    round_id,
                )
                    .using_encoded(sp_io::hashing::blake2_256)
            };
            let base = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
            let len = list.len() as u32;
            let index = base
                .wrapping_add(attempt.saturating_sub(1))
                .checked_rem(len)
                .unwrap_or(0) as usize;
            list.get(index).cloned()
        }

        /// Whether training epoch `epoch` of `task_id` completed its
        /// aggregation: every shard active in that epoch finalized and the
        /// all-shards barrier fired (for single-shard tasks: the epoch's
        /// round reached `Finalized`, exactly the pre-spec-21 meaning).
        /// Backs the rewards pallet's `RoundFinalizedProvider` settlement
        /// gate (wired in the runtime; no crate dependency in either
        /// direction).
        pub fn is_epoch_round_finalized(task_id: TaskId, epoch: u32) -> bool {
            FinalizedEpochRounds::<T>::contains_key(task_id, epoch)
        }

        /// Whether `reporter` may file a legacy V2.0 sketch status for
        /// `worker`'s `(task_id, epoch)` contribution. Backs the rewards
        /// pallet's `LegacySketchReporterProvider` (wired in the runtime).
        ///
        /// Requires all of: `epoch` is the task's live training epoch; the
        /// worker has at least one verified V2 commitment for it and none
        /// carries V2.1 vector metadata (on-chain openings are the only
        /// source of `Verified` for those); and `reporter` is the current
        /// attempt's leader of a still-live round on a shard the worker
        /// committed to.
        pub fn is_legacy_sketch_reporter(
            task_id: TaskId,
            epoch: u32,
            worker: &T::AccountId,
            reporter: &T::AccountId,
        ) -> bool {
            let Some(task) = flchain_task_registry::Pallet::<T>::tasks(task_id) else {
                return false;
            };
            if task.epoch != epoch {
                return false;
            }
            let infos: Vec<_> = T::CommitmentSource::verified_v2_commitments(task_id, epoch)
                .into_iter()
                .filter(|info| &info.worker == worker)
                .collect();
            if infos.is_empty() || infos.iter().any(|info| info.vector_len.is_some()) {
                return false;
            }
            infos.iter().any(|info| {
                Rounds::<T>::get(task_id, info.shard_index)
                    .is_some_and(|state| state.phase.is_live() && &state.leader == reporter)
            })
        }

        /// Transactional hook for task-registry's completion request.
        /// Snapshots the finite set of shards admitted before the request,
        /// freezes committed shards into the epoch barrier, and caches the
        /// pending/terminal state used by completion and reward guards.
        pub fn begin_completion_drain(task_id: TaskId, drain_epoch: u32) -> DispatchResult {
            let request = flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
                .ok_or(Error::<T>::TaskCompletionPending)?;
            ensure!(
                request.drain_epoch == drain_epoch,
                Error::<T>::TaskCompletionPending
            );
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(task.epoch == drain_epoch, Error::<T>::TaskCompletionPending);
            ensure!(
                u32::from(task.model.num_shards) <= T::MaxTaskShards::get(),
                Error::<T>::TooManyActiveShards
            );

            let committed_shards =
                T::CommitmentSource::verified_v2_commitment_shards(task_id, drain_epoch);
            let mut candidates: BoundedVec<ShardIndex, T::MaxTaskShards> = Default::default();
            for shard_index in committed_shards.iter().copied() {
                ensure!(
                    u32::from(shard_index) < u32::from(task.model.num_shards),
                    Error::<T>::UnknownShard
                );
                if !candidates.contains(&shard_index) {
                    candidates
                        .try_push(shard_index)
                        .map_err(|_| Error::<T>::TooManyActiveShards)?;
                }
            }
            // Empty rounds opened before the request are admitted work too,
            // even though they have no verified contribution yet.
            for shard_index in 0..task.model.num_shards {
                if Rounds::<T>::get(task_id, shard_index).is_some_and(|state| state.phase.is_live())
                    && !candidates.contains(&shard_index)
                {
                    candidates
                        .try_push(shard_index)
                        .map_err(|_| Error::<T>::TooManyActiveShards)?;
                }
            }

            // Freeze before any shard can finalize against the pre-request
            // active set. The task-registry call invokes this hook inside the
            // same storage transaction that publishes the request.
            EpochActiveShards::<T>::try_mutate(task_id, drain_epoch, |active| -> DispatchResult {
                // Carry-forward shards are part of the protocol's epoch
                // barrier and MUST remain: deleting an uncommitted sibling
                // here would let a creator request shutdown and make one
                // committed shard advance a multi-shard epoch alone. They do
                // not enter the drain frontier unless they also have admitted
                // commitment/live work; an incomplete carried barrier becomes
                // terminal failure (Rewards abstains) once that frontier is
                // empty.
                for shard_index in candidates.iter().copied() {
                    if !active.contains(&shard_index) {
                        active
                            .try_push(shard_index)
                            .map_err(|_| Error::<T>::TooManyActiveShards)?;
                    }
                }
                Ok(())
            })?;

            let mut pending: BoundedVec<ShardIndex, T::MaxTaskShards> = Default::default();
            for shard_index in candidates.iter().copied() {
                if !Self::round_is_terminal_for_epoch(task_id, shard_index, drain_epoch) {
                    pending
                        .try_push(shard_index)
                        .map_err(|_| Error::<T>::TooManyActiveShards)?;
                }
            }
            let had_verified_commitments = !committed_shards.is_empty();
            let terminal_failure = had_verified_commitments
                && pending.is_empty()
                && !Self::is_epoch_round_finalized(task_id, drain_epoch);
            CompletionDrainPendingShards::<T>::insert(task_id, pending);
            CompletionDrainStatus::<T>::insert(
                task_id,
                (drain_epoch, had_verified_commitments, terminal_failure),
            );
            Ok(())
        }

        /// Cleanup hook invoked immediately before task-registry removes a
        /// completed task's request. Ephemeral drain/barrier state is no
        /// longer actionable after the task becomes `Completed`.
        pub fn finish_completion_drain(task_id: TaskId, drain_epoch: u32) {
            if CompletionDrainStatus::<T>::get(task_id)
                .is_none_or(|(epoch, _, _)| epoch != drain_epoch)
            {
                return;
            }
            CompletionDrainStatus::<T>::remove(task_id);
            CompletionDrainPendingShards::<T>::remove(task_id);
            EpochActiveShards::<T>::remove(task_id, drain_epoch);
            EpochShardProgress::<T>::remove(task_id, drain_epoch);

            // Successful finalization may have advanced the task before the
            // completion cooldown elapsed and seeded an otherwise-unused next
            // epoch barrier. Reclaim that ephemeral carry as well.
            if let Some(current_epoch) = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .map(|task| task.epoch)
                .filter(|epoch| *epoch != drain_epoch)
            {
                EpochActiveShards::<T>::remove(task_id, current_epoch);
                EpochShardProgress::<T>::remove(task_id, current_epoch);
            }
        }

        /// Remove a shard from the cached drain frontier once it reaches a
        /// terminal outcome strictly attributed to the snapshotted epoch.
        /// Called after the barrier update on successful finalization so the
        /// cached terminal-failure bit observes the final barrier result.
        fn note_completion_shard_terminal(task_id: TaskId, epoch: u32, shard_index: ShardIndex) {
            let Some((drain_epoch, had_verified_commitments, _)) =
                CompletionDrainStatus::<T>::get(task_id)
            else {
                return;
            };
            if drain_epoch != epoch
                || !Self::round_is_terminal_for_epoch(task_id, shard_index, epoch)
            {
                return;
            }
            let drained = CompletionDrainPendingShards::<T>::mutate(task_id, |pending| {
                pending.retain(|shard| *shard != shard_index);
                pending.is_empty()
            });
            let terminal_failure = drained
                && had_verified_commitments
                && !Self::is_epoch_round_finalized(task_id, epoch);
            CompletionDrainStatus::<T>::insert(
                task_id,
                (drain_epoch, had_verified_commitments, terminal_failure),
            );
        }

        /// Whether aggregation still has bounded, actionable work admitted
        /// before a task's completion request.
        ///
        /// The scan is bounded by `MaxTaskShards`. A live round always counts
        /// as work, including an empty round opened before the request. For
        /// each shard with an already verified contribution in `drain_epoch`,
        /// work remains until that shard has a terminal outcome explicitly
        /// attributed to the same epoch. A `Closed` outcome is drained work
        /// (and a terminal aggregation failure), not permission to start an
        /// unbounded sequence of replacement rounds.
        pub fn has_completion_work(task_id: TaskId, drain_epoch: u32) -> bool {
            let Some(request) =
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
            else {
                return true;
            };
            if request.drain_epoch != drain_epoch {
                return true;
            }
            if Self::is_epoch_round_finalized(task_id, drain_epoch) {
                return false;
            }
            if let Some((snapshotted_epoch, _, _)) = CompletionDrainStatus::<T>::get(task_id) {
                if snapshotted_epoch != drain_epoch {
                    return true;
                }
                return CompletionDrainPendingShards::<T>::decode_len(task_id).unwrap_or_default()
                    > 0;
            }

            // A live request without its transactional observer snapshot is
            // corrupt/unmigrated state. Never infer "drained" by rescanning:
            // completion must fail closed until governance migrates or the
            // testnet is reset.
            true
        }

        fn round_is_terminal_for_epoch(
            task_id: TaskId,
            shard_index: ShardIndex,
            epoch: u32,
        ) -> bool {
            let Some(state) = Rounds::<T>::get(task_id, shard_index) else {
                return false;
            };
            RoundOutcomes::<T>::get((task_id, shard_index, state.round_id)).is_some_and(|outcome| {
                outcome.task_epoch == Some(epoch) && outcome.phase.is_terminal()
            })
        }

        /// True once a CLOSING epoch with verified contributions has no live
        /// drain work left but failed to complete its all-shards finalization
        /// barrier. A normal `Closed` round is not epoch-terminal because the
        /// interval cadence may still open a successor in the same task
        /// epoch; only a completion request seals that cadence. Rewards uses
        /// this distinction to abstain instead of treating
        /// infrastructure/aggregator failure as worker fault.
        pub fn is_epoch_round_terminal_failure(task_id: TaskId, epoch: u32) -> bool {
            let Some(request) =
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
            else {
                return false;
            };
            if request.drain_epoch != epoch {
                return false;
            }
            if Self::is_epoch_round_finalized(task_id, epoch) {
                return false;
            }
            if let Some((snapshotted_epoch, _, terminal_failure)) =
                CompletionDrainStatus::<T>::get(task_id)
            {
                return snapshotted_epoch == epoch && terminal_failure;
            }

            // Missing snapshot is unknown, never terminal failure: rewards
            // must defer rather than burn/abstain on unverifiable state.
            false
        }

        /// Aggregate committee-median loss delta (milli-units) of training
        /// epoch `epoch`: the SATURATING SUM of every finalized shard
        /// round's committee median for that epoch (per-shard rounds
        /// phase 5 / spec 22). Each shard round's median measures that
        /// shard's marginal loss contribution against the shared global
        /// model, so the sum is the epoch's total improvement. `None`
        /// while the barrier is incomplete or NO shard round carries a
        /// report; single-shard tasks reduce to the pre-spec-22 value
        /// (the one round's median). Backs the rewards pallet's
        /// `RoundLossProvider` (runtime wiring; spec 14).
        pub fn epoch_round_loss_delta(task_id: TaskId, epoch: u32) -> Option<i32> {
            let entries = FinalizedEpochRounds::<T>::get(task_id, epoch)?;
            let mut total: Option<i32> = None;
            for (shard_index, round_id) in entries.iter() {
                if let Some(outcome) = RoundOutcomes::<T>::get((task_id, *shard_index, *round_id))
                    && let Some((delta, _)) = outcome.loss_report
                {
                    total = Some(total.unwrap_or(0).saturating_add(delta));
                }
            }
            total
        }

        /// Median (lower median for even counts — deterministic and
        /// conservative) of the shard round's committee loss reports.
        fn round_loss_median(
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
        ) -> Option<i32> {
            let reports = RoundLossReports::<T>::get((task_id, shard_index, round_id));
            if reports.is_empty() {
                return None;
            }
            let mut values: Vec<i32> = reports.iter().map(|(_, value)| *value).collect();
            values.sort_unstable();
            Some(values[(values.len() - 1) / 2])
        }

        /// Is `shard_index` held back by the task's epoch barrier?
        ///
        /// True when the shard already recorded progress for the task's
        /// current training epoch but at least one expected sibling shard
        /// has not — i.e. opening this shard's next round would run it a
        /// full round ahead of the barrier (spec 23).
        pub fn epoch_barrier_pending(task_id: TaskId, shard_index: ShardIndex) -> bool {
            let Some(epoch) = flchain_task_registry::Pallet::<T>::tasks(task_id).map(|t| t.epoch)
            else {
                return false;
            };
            let progress = EpochShardProgress::<T>::get(task_id, epoch);
            if !progress.iter().any(|(shard, _)| *shard == shard_index) {
                return false;
            }
            EpochActiveShards::<T>::get(task_id, epoch)
                .iter()
                .any(|shard| !progress.iter().any(|(done, _)| done == shard))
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

        /// Build the canonical [`RoundContext`] for the SHARD's current round
        /// attempt (per-shard rounds, spec 21: `shard_id` selects which
        /// shard round the context describes AND is bound into the domain).
        /// `None` when the task or the shard's round does not exist.
        /// Exported for fl-pow / Python reuse (M3 binds worker submissions
        /// to this domain).
        pub fn round_context(task_id: TaskId, shard_id: ShardIndex) -> Option<RoundContext> {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)?;
            let state = Rounds::<T>::get(task_id, shard_id)?;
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

        /// Canonical binding hash of the shard's CURRENT round-attempt
        /// proposal (M4): `blake2_256(PROPOSAL_BINDING_DOMAIN ‖
        /// RoundContext::hash(round's shard) ‖ participant_root ‖
        /// transcript_root ‖ aggregate_sketch_hash ‖
        /// blake2_256(checkpoint_cid) ‖ da_manifest_hash)`. `None` when no
        /// proposal is stored. Attestation votes and conflicting-proposal
        /// evidence bind to this hash; Python twin:
        /// `flchain_fl.receipts.proposal_binding_hash`.
        pub fn proposal_binding_hash(
            task_id: TaskId,
            shard_index: ShardIndex,
            state: &RoundStateOf<T>,
        ) -> Option<[u8; 32]> {
            let proposal = state.proposal.as_ref()?;
            let ctx_hash = Self::round_context(task_id, shard_index)?.hash();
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

        /// Domain-separated conflicting-proposal evidence digest (spec 45):
        /// `blake2_256(CONFLICT_EVIDENCE_DOMAIN ‖ round_ctx_hash ‖
        /// alternative_proposal_hash)` where `round_ctx_hash` is the
        /// challenged attempt's [`RoundContext`] hash. The leader signs THIS
        /// digest when it equivocates; verifying the raw alternative hash
        /// (pre-spec-45 behavior) let any caller replay one of the leader's
        /// everyday receipt signatures — plain sr25519 over a 32-byte
        /// digest — as forged equivocation evidence. Python twin:
        /// `flchain_fl.receipts.conflict_evidence_digest`.
        pub fn conflict_evidence_digest(
            round_ctx_hash: &[u8; 32],
            alternative_proposal_hash: &[u8; 32],
        ) -> [u8; 32] {
            let mut preimage = Vec::with_capacity(CONFLICT_EVIDENCE_DOMAIN.len() + 32 * 2);
            preimage.extend_from_slice(CONFLICT_EVIDENCE_DOMAIN);
            preimage.extend_from_slice(round_ctx_hash);
            preimage.extend_from_slice(alternative_proposal_hash);
            sp_io::hashing::blake2_256(&preimage)
        }

        /// Aggregator submission-receipt digest (M4; V2 layout since
        /// spec 21): the message the leader signs in its gRPC responses.
        /// Layout (see [`crate::RECEIPT_DOMAIN`]): domain bytes raw, then
        /// SCALE-encoded worker / task / shard / round / attempt / index
        /// (fixed-width LE), one scope byte, and the raw 32-byte payload
        /// hash. The shard entered the layout with per-shard rounds so a
        /// receipt from one shard's data plane cannot back an omission
        /// challenge against another shard's participant set. Python twin:
        /// `flchain_fl.receipts.receipt_digest`.
        #[allow(clippy::too_many_arguments)]
        pub fn receipt_digest(
            worker: &T::AccountId,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            scope: u8,
            index: u32,
            payload_hash: &[u8; 32],
        ) -> [u8; 32] {
            let mut preimage =
                Vec::with_capacity(RECEIPT_DOMAIN.len() + 32 + 8 + 2 + 4 + 4 + 1 + 4 + 32);
            preimage.extend_from_slice(RECEIPT_DOMAIN);
            preimage.extend_from_slice(&worker.encode());
            preimage.extend_from_slice(&task_id.encode());
            preimage.extend_from_slice(&shard_index.encode());
            preimage.extend_from_slice(&round_id.encode());
            preimage.extend_from_slice(&attempt.encode());
            preimage.push(scope);
            preimage.extend_from_slice(&index.encode());
            preimage.extend_from_slice(payload_hash);
            sp_io::hashing::blake2_256(&preimage)
        }

        /// Payload-root-bound chunk-receipt digest (FL protocol v4).
        ///
        /// The field order and fixed-width little-endian encoding are the
        /// byte-for-byte twin of Python's
        /// `flchain_fl.receipts.receipt_digest_v3`. The production
        /// `AccountId32` SCALE encoding contributes exactly the raw 32-byte
        /// worker public key. The V2 helper above is intentionally unchanged
        /// for historical selective-omission evidence.
        #[allow(clippy::too_many_arguments)]
        pub fn receipt_digest_v3(
            protocol_version: u32,
            worker: &T::AccountId,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
            scope: u8,
            payload_root: &[u8; 32],
            chunk_index: u32,
            chunk_hash: &[u8; 32],
        ) -> [u8; 32] {
            super::receipt_digest_v3_encoded_worker(
                protocol_version,
                &worker.encode(),
                task_id,
                shard_index,
                round_id,
                attempt,
                scope,
                payload_root,
                chunk_index,
                chunk_hash,
            )
        }

        /// Slash the current attempt's leader at `bps` of its remaining
        /// aggregator bond (task-registry `AGGREGATOR_RESERVE_ID` named
        /// reserve) and, for 30%-tier slashes, evict it from the
        /// leader-election registry.
        fn slash_leader(
            task_id: TaskId,
            shard_index: ShardIndex,
            state: &RoundStateOf<T>,
            reason: AggregatorSlashReason,
            slash_bps: u32,
        ) {
            let slashed =
                flchain_task_registry::Pallet::<T>::slash_aggregator_bond(&state.leader, slash_bps);
            if matches!(
                reason,
                AggregatorSlashReason::WrongAggregate | AggregatorSlashReason::ConflictingProposal
            ) {
                flchain_task_registry::Pallet::<T>::evict_aggregator(&state.leader);
            }
            if !slashed.is_zero() {
                Self::deposit_event(Event::LeaderSlashed {
                    task_id,
                    shard_index,
                    round_id: state.round_id,
                    attempt: state.attempt,
                    leader: state.leader.clone(),
                    reason,
                    slash_bps,
                });
            }
        }

        /// Shared finalization effects (`Attesting` → `Finalized`), used by
        /// the M4 attestation quorum and the legacy `finalize_unattested`
        /// dev bridge:
        /// * the shard's canonical checkpoint pointer is updated (the ONLY
        ///   place it ever is),
        /// * the round outcome is archived,
        /// * the all-shards epoch barrier is advanced (spec 21): this shard
        ///   is marked finalized for the current training epoch, and once
        ///   EVERY shard that opened a round this epoch has finalized, the
        ///   task's training epoch advances (best-effort) and the
        ///   epoch→round index is written. Single-shard tasks (only shard 0
        ///   active) complete the barrier immediately — the pre-spec-21
        ///   behaviour. Executable twin:
        ///   `InMemoryChainClient._finalize_current_round`.
        fn do_finalize_round(
            task_id: TaskId,
            shard_index: ShardIndex,
            mut state: RoundStateOf<T>,
            unattested: bool,
        ) -> DispatchResult {
            let now = <frame_system::Pallet<T>>::block_number();
            let proposal = state.proposal.clone().ok_or(Error::<T>::PhaseMismatch)?;
            ensure!(
                AllowUnattested::<T>::get() || proposal.da_manifest_hash != [0; 32],
                Error::<T>::DataAvailabilityCommitmentRequired
            );

            // The training epoch this round aggregated: task.epoch BEFORE any
            // epoch advance below. Recorded so rewards settlement can gate
            // epoch E's V2 contributions on "the barrier for epoch E
            // completed" (see RoundFinalizedProvider in flchain-rewards).
            let task_epoch =
                flchain_task_registry::Pallet::<T>::tasks(task_id).map(|task| task.epoch);

            // A completion request may arrive after this round was opened.
            // Freeze every sibling shard that already had a verified
            // contribution before applying any finalization side effect, so
            // the first live shard cannot satisfy a stale one-shard barrier
            // and strand unopened work in the snapshotted epoch.
            if let Some(epoch) = task_epoch {
                Self::freeze_completion_drain_shards(task_id, epoch)?;
            }

            // Rewards latch is written only here, on Finalized, for the
            // CURRENT attempt's frozen participant set. `fail_attempt` and the
            // retry path clear `RoundParticipants`, so workers dropped by a
            // failed attempt are never marked Verified.
            if let Some(epoch) = task_epoch
                && let Some(participants) = RoundParticipants::<T>::get(task_id, shard_index)
            {
                for worker in participants.iter() {
                    T::SketchStatus::note_sketch_verified(task_id, epoch, worker);
                }
            }

            state.phase = RoundPhase::Finalized;
            state.ended_at = Some(now);

            // Canonical checkpoint pointer: updated ONLY on Finalized.
            CanonicalCheckpoint::<T>::insert(
                task_id,
                shard_index,
                (state.round_id, proposal.checkpoint_cid.clone()),
            );
            RoundOutcomes::<T>::insert(
                (task_id, shard_index, state.round_id),
                RoundOutcomeOf::<T> {
                    round_id: state.round_id,
                    shard_index,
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
                    loss_report: Self::round_loss_median(task_id, shard_index, state.round_id).zip(
                        RoundLossValidationSet::<T>::get((task_id, shard_index, state.round_id)),
                    ),
                },
            );
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, shard_index, state);

            // All-shards epoch barrier (spec 21; keyed by (task, epoch)
            // since spec 23). The barrier bookkeeping lives under the epoch
            // this round aggregated, so a shard that races ahead cannot
            // consume a later epoch's expectation set. A task that vanished
            // mid-round has no epoch to account against — finalize the
            // aggregate anyway and skip the barrier.
            if let Some(epoch) = task_epoch {
                // A shard that finalized without a registered active set
                // (defensive; every open_round registers) counts itself as
                // the only active shard.
                let active = {
                    let registered = EpochActiveShards::<T>::get(task_id, epoch);
                    if registered.is_empty() {
                        sp_std::vec![shard_index]
                    } else {
                        registered.into_inner()
                    }
                };
                let mut progress = EpochShardProgress::<T>::get(task_id, epoch);
                if !progress.iter().any(|(shard, _)| *shard == shard_index) {
                    progress
                        .try_push((shard_index, round_id))
                        .map_err(|_| Error::<T>::TooManyActiveShards)?;
                }
                if active
                    .iter()
                    .all(|shard| progress.iter().any(|(done, _)| done == shard))
                {
                    Self::complete_epoch_barrier(task_id, epoch, &active, &progress)?;
                } else {
                    EpochShardProgress::<T>::insert(task_id, epoch, progress);
                }
            }

            if let Some(epoch) = task_epoch {
                Self::note_completion_shard_terminal(task_id, epoch, shard_index);
            }

            Self::deposit_event(Event::RoundFinalized {
                task_id,
                shard_index,
                round_id,
                attempt,
                unattested,
            });
            Ok(())
        }

        /// Complete the epoch barrier once every expected shard has a
        /// terminal answer in `progress` (or the expectation set is empty):
        /// index the epoch's finalized rounds, emit the event, advance the
        /// training epoch (best-effort) and hand the finalized shard set
        /// forward as the NEXT epoch's expectation set, so no shard can
        /// complete that barrier on its own. The FULL per-shard round list
        /// is indexed under the epoch so rewards can aggregate loss deltas
        /// across shards (spec 22). Shared by `do_finalize_round` and by
        /// `fail_attempt`'s dead-shard release (spec 45).
        fn complete_epoch_barrier(
            task_id: TaskId,
            epoch: u32,
            active: &[ShardIndex],
            progress: &BoundedVec<(ShardIndex, RoundId), T::MaxTaskShards>,
        ) -> DispatchResult {
            FinalizedEpochRounds::<T>::insert(task_id, epoch, progress.clone());
            Self::deposit_event(Event::EpochBarrierCompleted {
                task_id,
                epoch,
                shards: active.len() as u32,
            });
            let mut carry: BoundedVec<ShardIndex, T::MaxTaskShards> = Default::default();
            for (shard, _) in progress.iter() {
                carry
                    .try_push(*shard)
                    .map_err(|_| Error::<T>::TooManyActiveShards)?;
            }
            EpochActiveShards::<T>::remove(task_id, epoch);
            EpochShardProgress::<T>::remove(task_id, epoch);
            flchain_task_registry::Pallet::<T>::advance_task_epoch_unchecked(task_id)?;
            // Seed the next epoch only once the advance is known — re-read
            // rather than assuming epoch + 1.
            if let Some(next) = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .map(|task| task.epoch)
                .filter(|next| *next != epoch)
            {
                EpochActiveShards::<T>::insert(task_id, next, carry);
            }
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
            shard_index: ShardIndex,
            expected: RoundPhase,
        ) -> Result<(T::AccountId, RoundStateOf<T>), sp_runtime::DispatchError> {
            let who = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id, shard_index).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(state.phase == expected, Error::<T>::PhaseMismatch);
            ensure!(who == state.leader, Error::<T>::NotRoundLeader);
            Ok((who, state))
        }

        /// Open a new round attempt with a fresh `Open` state and a leader
        /// snapshot. Used for round 1, retries and follow-up rounds. Also
        /// registers the shard as ACTIVE for the task's current training
        /// epoch — the epoch barrier waits for every registered shard to
        /// finalize (spec 21).
        #[frame_support::transactional]
        fn open_round(
            task_id: TaskId,
            shard_index: ShardIndex,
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
            // A signed crank may pass any u16 shard id. Without this check a
            // bogus shard is registered in EpochActiveShards and can never
            // finalize, permanently wedging the all-shards epoch barrier.
            ensure!(
                (shard_index as u32) < task.model.num_shards as u32,
                Error::<T>::UnknownShard
            );
            Self::ensure_completion_round_may_open(&task, task_id, shard_index, round_id, attempt)?;
            let committed = T::CommitmentSource::verified_v2_commitment_shards(task_id, task.epoch);
            let assignments = flchain_task_registry::Pallet::<T>::assignments_for(task_id);
            let closing =
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id).is_some();
            // Bootstrap authorizes threshold preparation, never an empty result.
            ensure!(
                committed.contains(&shard_index)
                    || (!closing
                        && flchain_task_registry::Pallet::<T>::assignments_have_required_cohort(
                            &assignments,
                            shard_index
                        )),
                Error::<T>::ShardWithoutCommitments
            );
            let leader = Self::round_leader(task_id, shard_index, round_id, attempt)
                .ok_or(Error::<T>::NoAggregators)?;
            // Epoch barrier registration (spec 21; keyed by (task, epoch)
            // since spec 23 — a round always accounts to the epoch it opens
            // in, never to whatever epoch happens to be current when it
            // finalizes). During completion, freeze the FULL set of shards
            // that already have verified contributions before opening the
            // first drain round. The same freeze is repeated at finalization
            // because the request may have arrived after this round opened.
            Self::freeze_completion_drain_shards(task_id, task.epoch)?;
            EpochActiveShards::<T>::try_mutate(task_id, task.epoch, |active| -> DispatchResult {
                ensure!(
                    u32::from(task.model.num_shards) <= T::MaxTaskShards::get(),
                    Error::<T>::TooManyActiveShards
                );
                if !closing {
                    for shard in 0..task.model.num_shards {
                        if !Self::round_is_terminal_for_epoch(task_id, shard, task.epoch)
                            && (committed.contains(&shard)
                                || flchain_task_registry::Pallet::<T>::assignments_have_required_cohort(&assignments, shard))
                            && !active.contains(&shard)
                        {
                            active.try_push(shard).map_err(|_| Error::<T>::TooManyActiveShards)?;
                        }
                    }
                }
                if !active.contains(&shard_index) {
                    active
                        .try_push(shard_index)
                        .map_err(|_| Error::<T>::TooManyActiveShards)?;
                }
                Ok(())
            })?;
            // M3: openings and the frozen participant set are bound to one
            // round attempt; a new attempt/round restarts the pipeline
            // (workers resubmit against the new seed). Bound the prefix
            // clear (and its crank weight) by `MaxOpeningsClear` so a
            // divergence between `MaxRoundParticipants` and fl-pow's
            // verified-commitment cap is priced instead of silently
            // under-weighed.
            let _ = RoundOpenings::<T>::clear_prefix(
                (task_id, shard_index),
                T::MaxOpeningsClear::get(),
                None,
            );
            RoundParticipants::<T>::remove(task_id, shard_index);
            // Invariant: a failed attempt's S5 alignment must not survive into
            // settlement for a later attempt's participant set. Drop THIS
            // shard's (task, epoch) entries; the new attempt re-records them
            // at `close_openings`, so rewards settle only the cohort that
            // actually finalizes.
            Self::ensure_round_alignment_migrated(task_id, task.epoch);
            RoundAlignment::<T>::mutate(task_id, task.epoch, |entries| {
                entries.retain(|(shard, _, _)| *shard != shard_index);
            });
            // S6a: the exclusion set describes one cohort of one attempt.
            // Leaving it behind would let a reader attribute the previous
            // attempt's outliers to the new one — and, once S6b enforces it,
            // exclude workers on evidence from a round they were not in.
            RoundExcluded::<T>::remove(task_id, shard_index);
            RoundAuditPending::<T>::remove(task_id, shard_index);
            // M4: attestation votes bind to one attempt's proposal hash;
            // stale votes are also rejected by the hash check, but clearing
            // keeps the buffer bounded across attempts.
            AttestationVotes::<T>::remove(task_id, shard_index);
            // Spec 14: loss reports bind to one attempt's proposed
            // checkpoint; a retried (or fresh) round starts with none.
            RoundLossReports::<T>::remove((task_id, shard_index, round_id));
            RoundLossValidationSet::<T>::remove((task_id, shard_index, round_id));
            RoundAttestationRoster::<T>::remove((task_id, shard_index, round_id));
            // spec 45: pin the attestation committee for THIS round. Votes
            // and loss reports check the snapshot, so a session rotation
            // inside the window can neither add a voter nor move the quorum
            // denominator mid-round. A provider roster that overflows the
            // bound is truncated — bounded above `MaxActiveDelegates`, that
            // can only happen in a mis-wired runtime, and a truncated
            // committee degrades to a smaller quorum rather than to none.
            let roster: BoundedVec<T::AccountId, T::MaxAttestationCommitteeSize> =
                T::AttestationCommittee::members()
                    .into_iter()
                    .take(T::MaxAttestationCommitteeSize::get() as usize)
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| Error::<T>::TooManyAttestationVotes)?;
            RoundAttestationRoster::<T>::insert((task_id, shard_index, round_id), roster);
            let deadline = now.saturating_add(T::PhaseTimeoutBlocks::get().saturated_into());
            Rounds::<T>::insert(
                task_id,
                shard_index,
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
                shard_index,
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
            shard_index: ShardIndex,
            state: RoundStateOf<T>,
            now: BlockNumberFor<T>,
            failure: RoundPhase,
        ) -> DispatchResult {
            AttemptHistory::<T>::try_mutate((task_id, shard_index, state.round_id), |history| {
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
            if !Paused::<T>::get()
                && !RoundAuditPending::<T>::contains_key(task_id, shard_index)
                && state.attempt < T::MaxAttemptsPerRound::get()
            {
                let next_attempt = state.attempt.saturating_add(1);
                if Self::open_round(task_id, shard_index, state.round_id, next_attempt, now).is_ok()
                {
                    if let Some(new_state) = Rounds::<T>::get(task_id, shard_index) {
                        Self::deposit_event(Event::RoundRetrying {
                            task_id,
                            shard_index,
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
                let task_epoch =
                    flchain_task_registry::Pallet::<T>::tasks(task_id).map(|task| task.epoch);
                // Every terminal path after an evidence gate must abstain at
                // settlement, including an independently proven bad leader
                // proposal. A leader offence is not missing worker evidence.
                if RoundAuditPending::<T>::contains_key(task_id, shard_index)
                    && let Some(epoch) = task_epoch
                {
                    AbortedAuditEpochs::<T>::insert(task_id, epoch, true);
                }
                RoundOutcomes::<T>::insert(
                    (task_id, shard_index, state.round_id),
                    RoundOutcomeOf::<T> {
                        round_id: state.round_id,
                        shard_index,
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        phase: RoundPhase::Closed,
                        proposal: None,
                        finalized_at: None,
                        settled_at: None,
                        ended_at: now,
                        // A Closed round never advanced the task epoch, but
                        // retaining the epoch it attempted lets completion
                        // and reward settlement distinguish terminal
                        // infrastructure failure from a round still pending.
                        task_epoch,
                        // ... and produced no accountable checkpoint to
                        // evaluate a loss delta against.
                        loss_report: None,
                    },
                );
                let mut closed = state;
                closed.phase = RoundPhase::Closed;
                closed.ended_at = Some(now);
                let (round_id, attempts) = (closed.round_id, closed.attempt);
                Rounds::<T>::insert(task_id, shard_index, closed);
                if let Some(epoch) = task_epoch {
                    // spec 45: a round that can never produce an outcome
                    // must not hold the epoch barrier. Drop this shard from
                    // the expectation set; if every remaining expected
                    // shard already recorded progress, the barrier
                    // completes now (a vacuously-empty expectation set
                    // counts — an epoch whose shards all failed advances
                    // with nothing produced instead of wedging the task).
                    // While a completion request owns the epoch's drain
                    // bookkeeping the barrier must NOT advance it past
                    // `drain_epoch`: `note_completion_shard_terminal`
                    // accounts terminal drain shards itself.
                    let draining =
                        flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
                            .is_some_and(|request| request.drain_epoch == epoch);
                    if !draining {
                        let committed_shards =
                            T::CommitmentSource::verified_v2_commitment_shards(task_id, epoch);
                        if committed_shards.contains(&shard_index) {
                            // A committed shard that exhausts retries never
                            // emits `note_sketch_verified` for its honest
                            // workers. Mark the epoch aborted before releasing
                            // or advancing the barrier so `pallet-rewards`
                            // abstains instead of slashing honest committed
                            // workers for `MissingSketchOpening`.
                            AbortedAuditEpochs::<T>::insert(task_id, epoch, true);
                        }
                        let mut active = EpochActiveShards::<T>::get(task_id, epoch);
                        if active.contains(&shard_index) {
                            active.retain(|shard| *shard != shard_index);
                            let progress = EpochShardProgress::<T>::get(task_id, epoch);
                            if active
                                .iter()
                                .all(|shard| progress.iter().any(|(done, _)| done == shard))
                            {
                                if progress.is_empty() && committed_shards.is_empty() {
                                    EpochActiveShards::<T>::remove(task_id, epoch);
                                } else {
                                    Self::complete_epoch_barrier(
                                        task_id, epoch, &active, &progress,
                                    )?;
                                }
                            } else {
                                EpochActiveShards::<T>::insert(task_id, epoch, active);
                            }
                        }
                    }
                    Self::note_completion_shard_terminal(task_id, epoch, shard_index);
                }
                Self::deposit_event(Event::RoundClosed {
                    task_id,
                    shard_index,
                    round_id,
                    attempts,
                });
                Ok(())
            }
        }

        /// Retire all pre-commit authority before the grace-gated empty skip.
        /// Called transactionally after FL-PoW's authoritative emptiness checks.
        #[frame_support::transactional]
        pub fn close_empty_epoch(task_id: TaskId, epoch: u32) -> DispatchResult {
            ensure!(!Paused::<T>::get(), Error::<T>::Paused);
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(task.epoch == epoch, Error::<T>::EpochBarrierPending);
            if task.verification_profile != VerificationProfile::V2Sketch {
                return Ok(());
            }
            ensure!(
                u32::from(task.model.num_shards) <= T::MaxTaskShards::get(),
                Error::<T>::TooManyActiveShards
            );
            ensure!(
                T::CommitmentSource::verified_v2_commitment_shards(task_id, epoch).is_empty(),
                Error::<T>::ShardWithoutCommitments
            );
            ensure!(
                EpochShardProgress::<T>::get(task_id, epoch).is_empty()
                    && !FinalizedEpochRounds::<T>::contains_key(task_id, epoch),
                Error::<T>::EpochBarrierPending
            );
            ensure!(
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id).is_none(),
                Error::<T>::TaskCompletionPending
            );
            let now = frame_system::Pallet::<T>::block_number();
            for shard_index in 0..task.model.num_shards {
                let Some(mut state) =
                    Rounds::<T>::get(task_id, shard_index).filter(|state| state.phase.is_live())
                else {
                    continue;
                };
                AttemptHistory::<T>::try_mutate(
                    (task_id, shard_index, state.round_id),
                    |history| {
                        history
                            .try_push(AttemptRecordOf::<T> {
                                attempt: state.attempt,
                                leader: state.leader.clone(),
                                reached_phase: state.phase,
                                final_phase: RoundPhase::Closed,
                                opened_at: state.opened_at,
                                closed_at: now,
                            })
                            .map_err(|_| Error::<T>::TooManyAttempts)
                    },
                )?;
                RoundOutcomes::<T>::insert(
                    (task_id, shard_index, state.round_id),
                    RoundOutcomeOf::<T> {
                        round_id: state.round_id,
                        shard_index,
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        phase: RoundPhase::Closed,
                        proposal: None,
                        finalized_at: None,
                        settled_at: None,
                        ended_at: now,
                        task_epoch: Some(epoch),
                        loss_report: None,
                    },
                );
                state.phase = RoundPhase::Closed;
                state.ended_at = Some(now);
                Self::deposit_event(Event::RoundClosed {
                    task_id,
                    shard_index,
                    round_id: state.round_id,
                    attempts: state.attempt,
                });
                Rounds::<T>::insert(task_id, shard_index, state);
            }
            EpochActiveShards::<T>::remove(task_id, epoch);
            EpochShardProgress::<T>::remove(task_id, epoch);
            Ok(())
        }

        pub fn close_empty_epoch_weight() -> Weight {
            let n = u64::from(T::MaxTaskShards::get());
            T::DbWeight::get()
                .reads_writes(6 + 2 * n, 2 + 3 * n)
                .saturating_add(Weight::from_parts(
                    30_000_000 + n * 2_000_000,
                    16 * 1024 + n * 4096,
                ))
        }

        /// Bounds assignment de-duplication and the per-shard terminal scan.
        /// Conservative until target-hardware benchmarking (B1).
        pub fn bootstrap_weight() -> Weight {
            let n = u64::from(T::MaxTaskShards::get());
            let a = u64::from(T::MaxAssignmentsPerTask::get());
            T::DbWeight::get()
                .reads(1 + 2 * n)
                .saturating_add(Weight::from_parts(
                    50_000 * (a * a + n * a) + n * 1_000_000,
                    a * 128 + n * 4096,
                ))
        }

        /// Snapshot every shard with a verified contribution in a closing
        /// epoch into that epoch's barrier. This is intentionally safe to
        /// call both while opening and while finalizing a round: the bounded
        /// active set is de-duplicated, and outside the request's exact
        /// `drain_epoch` it is a no-op.
        fn freeze_completion_drain_shards(task_id: TaskId, epoch: u32) -> DispatchResult {
            let Some(request) =
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
            else {
                return Ok(());
            };
            if request.drain_epoch != epoch {
                return Ok(());
            }
            // The observer snapshot already froze the complete pre-request
            // shard set transactionally. Keep this path only as defensive
            // barrier protection for corrupt/unmigrated fail-closed state.
            if CompletionDrainStatus::<T>::get(task_id)
                .is_some_and(|(snapshotted_epoch, _, _)| snapshotted_epoch == epoch)
            {
                return Ok(());
            }

            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                u32::from(task.model.num_shards) <= T::MaxTaskShards::get(),
                Error::<T>::TooManyActiveShards
            );
            let committed_shards =
                T::CommitmentSource::verified_v2_commitment_shards(task_id, epoch);
            EpochActiveShards::<T>::try_mutate(task_id, epoch, |active| -> DispatchResult {
                for shard_index in committed_shards.iter().copied() {
                    ensure!(
                        u32::from(shard_index) < u32::from(task.model.num_shards),
                        Error::<T>::UnknownShard
                    );
                    if !active.contains(&shard_index) {
                        active
                            .try_push(shard_index)
                            .map_err(|_| Error::<T>::TooManyActiveShards)?;
                    }
                }
                Ok(())
            })
        }

        /// During completion, admit no new training work while preserving a
        /// finite drain path for work that was already verified.
        ///
        /// * A task with no round yet may open one drain round for a shard
        ///   that has a verified contribution in the snapshotted epoch.
        /// * A live round may retry the same `round_id` until its normal
        ///   `MaxAttemptsPerRound` bound is exhausted.
        /// * A terminal round from an older epoch may open the one drain round
        ///   for the snapshotted epoch.
        /// * Once that epoch records any terminal outcome, cadence cannot
        ///   open another round for the shard.
        fn ensure_completion_round_may_open(
            task: &flchain_task_registry::TrainingTaskOf<T>,
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
        ) -> DispatchResult {
            let Some(request) =
                flchain_task_registry::Pallet::<T>::task_completion_request(task_id)
            else {
                return Ok(());
            };
            ensure!(
                task.epoch == request.drain_epoch,
                Error::<T>::TaskCompletionPending
            );
            let Some((snapshotted_epoch, _, _)) = CompletionDrainStatus::<T>::get(task_id) else {
                return Err(Error::<T>::TaskCompletionPending.into());
            };
            ensure!(
                snapshotted_epoch == request.drain_epoch
                    && CompletionDrainPendingShards::<T>::get(task_id).contains(&shard_index),
                Error::<T>::TaskCompletionPending
            );

            match Rounds::<T>::get(task_id, shard_index) {
                None => {
                    ensure!(
                        round_id == 1 && attempt == 1,
                        Error::<T>::TaskCompletionPending
                    );
                }
                Some(current) if current.phase.is_live() => {
                    ensure!(
                        round_id == current.round_id
                            && attempt == current.attempt.saturating_add(1),
                        Error::<T>::TaskCompletionPending
                    );
                }
                Some(current) => {
                    let prior_epoch =
                        RoundOutcomes::<T>::get((task_id, shard_index, current.round_id))
                            .and_then(|outcome| outcome.task_epoch);
                    ensure!(
                        attempt == 1
                            && round_id == current.round_id.saturating_add(1)
                            && prior_epoch.is_some_and(|epoch| epoch < request.drain_epoch),
                        Error::<T>::TaskCompletionPending
                    );
                }
            }
            Ok(())
        }

        /// Finality-gated round randomness (M7, closes the M2 TODO):
        ///
        /// ```text
        /// seed = blake2_256(SCALE(
        ///     "FLCHAIN-ROUND-SEED-V2",
        ///     FL_PROTOCOL_VERSION,
        ///     task_id, round_id, attempt,
        ///     RoundContext::hash(round's shard),  // full round domain
        ///     block_hash(now - max(SeedFinalityLagBlocks, 1)),
        /// ))
        /// ```
        ///
        /// The entropy block is `SeedFinalityLagBlocks` deep, so with GRANDPA
        /// live it is (heuristically) final and cannot be swapped by the
        /// author who includes `finalize_seed`. Folding the `RoundContext`
        /// binds the seed to protocol version, genesis hash, model hash,
        /// params id, verification profile AND the round's shard (spec 21 —
        /// concurrent shard rounds get distinct seeds; shard 0 is
        /// bit-identical to the pre-spec-21 derivation) in addition to the
        /// task/round/attempt triple. Deterministic given chain state.
        fn derive_round_seed(
            task_id: TaskId,
            shard_index: ShardIndex,
            round_id: RoundId,
            attempt: u32,
        ) -> [u8; 32] {
            let current = <frame_system::Pallet<T>>::block_number();
            let lag: BlockNumberFor<T> = T::SeedFinalityLagBlocks::get().max(1).into();
            let height = current.saturating_sub(lag);
            let lagged_hash = <frame_system::Pallet<T>>::block_hash(height);
            let ctx_hash = Self::round_context(task_id, shard_index)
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
