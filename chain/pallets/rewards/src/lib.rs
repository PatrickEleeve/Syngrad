#![cfg_attr(not(feature = "std"), no_std)]

mod contribution;
mod reputation;
mod slashing;

#[cfg(test)]
mod tests;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::traits::Get;
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;
use sp_runtime::traits::SaturatedConversion;

pub use contribution::{
    ContributionScore, DEFAULT_MAX_LOSS_DELTA_MILLI, TaskContributionScore, contribution_weights,
    quality_factor_bps,
};
pub use pallet::*;
pub use reputation::{DEFAULT_REPUTATION, MAX_REPUTATION, update_reputation};
pub use slashing::{SlashOutcome, SlashReason, apply_slash};

/// DEPRECATED spec-14 alias for [`contribution_weights`] (`shapley.rs` was
/// renamed to `contribution.rs`). The helper samples a concave resource/quality
/// utility, not coalition-model validation loss, and current settlement does
/// not call it. Uses the default loss-delta clip bound; kept for one release.
#[deprecated(
    note = "renamed to `contribution_weights` in spec 14; this alias will be removed next release"
)]
pub fn approximate_shapley_weights<AccountId: Clone + codec::Encode>(
    contributions: &[ContributionScore<AccountId>],
) -> sp_std::vec::Vec<(AccountId, sp_runtime::Perbill)> {
    contribution_weights(contributions, DEFAULT_MAX_LOSS_DELTA_MILLI)
}

/// Whether the aggregation round that aggregated training epoch `epoch` of
/// `task_id` reached `Finalized` (or `Settled`).
///
/// Defined here (not in `flchain-aggregation`) so the rewards crate does not
/// grow a dependency on the aggregation pallet; the runtime wires this to
/// `flchain_aggregation::Pallet::is_epoch_round_finalized`.
///
/// Epoch ↔ round mapping: for V2 tasks the aggregation pallet is the sole
/// epoch driver — a `Finalized` round advances `task.epoch` from E to E+1.
/// "The round for epoch E" is therefore the round whose finalization observed
/// `task.epoch == E` (i.e. the finalize that advanced the task INTO E+1); the
/// aggregation pallet records that mapping at finalize time in
/// `FinalizedEpochRounds(task_id, E) -> round_id`.
pub trait RoundFinalizedProvider {
    fn is_finalized(task_id: flchain_task_registry::TaskId, epoch: u32) -> bool;

    /// Whether the round ended without a usable aggregate for reasons that
    /// do not establish worker fault (for example an expired/aborted leader
    /// or committee lifecycle). Such a terminal infrastructure outcome is an
    /// abstention: rewards are withheld, but workers are not slashed.
    fn is_terminal_failure(_task_id: flchain_task_registry::TaskId, _epoch: u32) -> bool {
        false
    }
}

/// The attestation committee's MEDIAN loss-delta report (milli-units,
/// positive = validation loss went down) for the aggregation round that
/// aggregated training epoch `epoch` of `task_id`; `None` while no committee
/// member has reported one (spec 14).
///
/// Defined here (not in `flchain-aggregation`) for the same reason as
/// [`RoundFinalizedProvider`]: the runtime wires this to
/// `flchain_aggregation::Pallet::epoch_round_loss_delta`, keeping the two
/// crates dependency-free of each other. The rewards pallet clips the value
/// to `±Config::MaxLossDeltaMilli` before folding it into the worker-local
/// payout quality factor.
pub trait RoundLossProvider {
    fn loss_delta_milli(task_id: flchain_task_registry::TaskId, epoch: u32) -> Option<i32>;
}

/// Who may file a legacy V2.0 sketch status through
/// [`Pallet::record_epoch_sketch_status`]. The runtime wires this to
/// `flchain_aggregation::Pallet::is_legacy_sketch_reporter`: only the live
/// round leader of a shard the worker committed to, and only for a worker
/// whose commitments carry no V2.1 vector metadata.
///
/// The `()` implementation authorizes nobody (fail closed).
pub trait LegacySketchReporterProvider<AccountId> {
    fn is_authorized(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
        reporter: &AccountId,
    ) -> bool;
}

impl<AccountId> LegacySketchReporterProvider<AccountId> for () {
    fn is_authorized(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
        _reporter: &AccountId,
    ) -> bool {
        false
    }
}

impl RoundLossProvider for () {
    fn loss_delta_milli(_task_id: flchain_task_registry::TaskId, _epoch: u32) -> Option<i32> {
        None
    }
}

/// Whether a worker's contribution for a training epoch is still inside the
/// delayed audit-selection, base-vote or fraud-challenge lifecycle.
///
/// Defined in rewards and implemented by the runtime so this pallet does not
/// reach directly into FL-PoW storage. Settlement must defer while this returns
/// true: a provisional FAIL cannot be paid and later downgraded to a partial
/// late-audit slash.
pub trait AuditFinalityProvider<AccountId> {
    fn has_unresolved(epoch: u32, worker: &AccountId) -> bool;
}

/// S5: this worker's leave-one-out alignment for a task/epoch, in bps
/// (±10_000). Wired in the runtime to
/// `flchain_aggregation::Pallet::worker_alignment_bps`.
///
/// `None` means "no signal" and MUST settle as neutral, not as zero
/// contribution: a worker whose round never reached the openings phase has
/// not been shown to be a free-rider, and paying it as one would penalise
/// an aggregator failure.
pub trait AlignmentProvider<AccountId> {
    fn alignment_bps(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
    ) -> Option<i32>;

    /// Drop the scoring record after this epoch's rewards have been paid.
    /// Aggregation prune must not delete it earlier.
    fn consume_alignment(_task_id: flchain_task_registry::TaskId, _epoch: u32) {}
}

impl<AccountId> AlignmentProvider<AccountId> for () {
    fn alignment_bps(
        _task_id: flchain_task_registry::TaskId,
        _epoch: u32,
        _worker: &AccountId,
    ) -> Option<i32> {
        None
    }
}

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct RewardRecipient<AccountId> {
    pub account: AccountId,
    pub amount: u128,
    pub contribution_score: u32,
}

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct ReputationUpdate<AccountId> {
    pub account: AccountId,
    pub contribution_score: u32,
    pub slashed: bool,
}

/// Monotonic identifier for a backed reward waiting out its maturity delay.
///
/// Reward ids are deliberately independent of task/training epoch numbers:
/// task epochs may be reused by unrelated tasks and settlement is batched.
pub type RewardId = u64;

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct PendingRewardData<AccountId, BlockNumber> {
    pub account: AccountId,
    pub amount: u128,
    pub unlock_at: BlockNumber,
    /// Task training epoch used by the reward settlement/finality gate.
    pub epoch: u32,
}

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct SlashRecord {
    pub reason: SlashReason,
    pub amount: u128,
    pub applied_bps: u16,
    /// Task training epoch the slash was attributed to (telemetry).
    pub epoch: u32,
    /// Chain/session epoch at slash time — the only clock that is comparable
    /// across tasks. Escalation windows use this, not `epoch`.
    pub chain_epoch: u32,
}

/// Pre-`chain_epoch` layout. The v0→v1 migration decodes existing
/// `SlashHistory` values as this type before rewriting them.
#[derive(Encode, Decode, Clone, RuntimeDebug)]
pub(crate) struct LegacySlashRecord {
    reason: SlashReason,
    amount: u128,
    applied_bps: u16,
    epoch: u32,
}

#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub enum SketchVerificationStatus {
    Verified,
    SketchMismatch,
    PayloadInconsistency,
    MissingOpening,
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::storage::StoragePrefixedMap;
    use frame_support::traits::{
        ConstU32, Currency, ExistenceRequirement, NamedReservableCurrency,
    };
    use frame_support::{BoundedVec, PalletId, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_runtime::Perbill;
    use sp_runtime::traits::{AccountIdConversion, Saturating, Zero};
    use sp_std::vec::Vec;

    use flchain_task_registry::{TaskId, WORKER_RESERVE_ID};

    use super::{
        AlignmentProvider, AuditFinalityProvider, ContributionScore, DEFAULT_REPUTATION,
        LegacySketchReporterProvider, MAX_REPUTATION, PendingRewardData, RewardId,
        RoundFinalizedProvider, RoundLossProvider, SketchVerificationStatus, SlashReason,
        SlashRecord, TaskContributionScore, apply_slash, quality_factor_bps, update_reputation,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_fl_pow::Config
    {
        #[pallet::constant]
        type MaxRewardRecipients: Get<u32>;
        type RewardsActive: Get<bool>;

        #[pallet::constant]
        type MaxSlashHistory: Get<u32>;

        /// Staking currency. Must be the same underlying currency (and named
        /// reserve) the task-registry pallet reserves the worker bond in, so
        /// slashing here actually reduces the worker's reserved stake.
        type Currency: frame_support::traits::NamedReservableCurrency<
                Self::AccountId,
                ReserveIdentifier = [u8; 8],
                Balance = u128,
            >;

        /// Sovereign account holding the real currency that backs every
        /// epoch-pool, pending and claimable reward liability.
        #[pallet::constant]
        type RewardPalletId: Get<PalletId>;

        /// Explicit safety/observability delay after audit-final settlement.
        /// Ordinary governance/protocol slashing can still debit backed
        /// pending rewards during this interval.
        #[pallet::constant]
        type RewardMaturityDelay: Get<BlockNumberFor<Self>>;

        /// Hard bound for the permissionless maturity crank.
        #[pallet::constant]
        type MaxMatureRewardsPerCall: Get<u32>;

        /// Reward units drawn from the task's escrow per verified commitment.
        /// The epoch reward pool only ever contains what was actually moved
        /// into the sovereign pot, so total rewards distributed can never
        /// exceed total task funding (reward conservation).
        #[pallet::constant]
        type BaseRewardPerCommitment: Get<u128>;

        /// Settlement gate for V2 (sketch-profile) contributions: an epoch's
        /// contribution to a task only settles once that task's aggregation
        /// round for the epoch reached `Finalized`/`Settled` (wired to the
        /// aggregation pallet in the runtime). V1 tasks are unaffected.
        type RoundFinalized: RoundFinalizedProvider;

        /// O(1) FL-PoW finality gate, wired by the runtime. A worker's epoch
        /// contribution remains in reward escrow while a delayed selection or
        /// scheduled/provisional audit is unresolved.
        type AuditFinality: AuditFinalityProvider<Self::AccountId>;

        /// Per-commitment cap on self-reported `num_samples`, applied at
        /// observer time (spec 14): samples beyond the cap earn nothing, so
        /// inflating the field stops paying.
        #[pallet::constant]
        type MaxSamplesPerCommitment: Get<u32>;

        /// Clip bound (milli-units) for the committee-reported round loss
        /// delta folded into the worker-local payout performance factor
        /// (spec 14).
        #[pallet::constant]
        type MaxLossDeltaMilli: Get<u32>;

        /// Committee-median round loss delta per (task, epoch) — wired to
        /// the aggregation pallet's `report_round_loss` median in the
        /// runtime (spec 14).
        type RoundLoss: RoundLossProvider;

        /// S5: per-worker leave-one-out alignment source, wired to the
        /// aggregation pallet in the runtime. `()` disables the signal and
        /// settles every worker neutral, which reproduces the pre-S5
        /// behaviour exactly.
        type Alignment: AlignmentProvider<Self::AccountId>;

        /// Authoritative chain/session epoch (wired to DPoS). Slash-escalation
        /// windows compare this clock, not per-task training epochs, which
        /// are independent across tasks.
        type ChainEpoch: Get<u32>;

        /// Authorization source for the legacy V2.0
        /// `record_epoch_sketch_status` path (wired to the aggregation
        /// pallet's live round leader in the runtime).
        type LegacySketchReporter: LegacySketchReporterProvider<Self::AccountId>;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// Version 1: `SlashRecord` gained `chain_epoch`; `TaskSettledEpochs`
    /// scopes the commitment gate per task.
    pub(crate) const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    /// Keys visited per block while rewriting legacy `SlashHistory` values.
    /// Small enough that the upgrade block cannot exceed its weight budget;
    /// `on_initialize` continues the walk until the prefix is exhausted
    /// Tests use a tighter bound so the cursor path is exercised.
    #[cfg(not(test))]
    const SLASH_HISTORY_MIGRATE_LIMIT: u32 = 64;
    #[cfg(test)]
    const SLASH_HISTORY_MIGRATE_LIMIT: u32 = 2;

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn integrity_test() {
            assert!(
                !T::RewardMaturityDelay::get().is_zero(),
                "RewardMaturityDelay must be positive",
            );
            assert!(
                T::MaxMatureRewardsPerCall::get() > 0,
                "MaxMatureRewardsPerCall must be positive",
            );
            assert!(
                T::BaseRewardPerCommitment::get() >= <T as Config>::Currency::minimum_balance(),
                "BaseRewardPerCommitment must be at least the existential deposit",
            );
        }

        fn on_runtime_upgrade() -> Weight {
            Self::migrate_slash_history_batch()
        }

        fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
            Self::migrate_slash_history_batch()
        }
    }

    /// Frozen pre-pot reward ledger.
    ///
    /// These values were created by the retired burn-and-IOU design and are
    /// intentionally NOT redeemable by [`Pallet::claim_rewards`]. Silently
    /// making them claimable would mint an unbacked liability. Testnets reset
    /// this storage; a live-chain migration would first have to fund the pot
    /// explicitly from governance/treasury assets.
    #[pallet::storage]
    #[pallet::getter(fn legacy_reward_balances)]
    pub type RewardBalances<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    /// FIFO queue of currency-backed rewards waiting out the maturity delay.
    /// `MaturityCursor` walks monotonically through these Identity-hashed ids;
    /// unlock blocks are non-decreasing by construction.
    #[pallet::storage]
    #[pallet::getter(fn pending_rewards)]
    pub type PendingRewards<T: Config> = StorageMap<
        _,
        Identity,
        RewardId,
        PendingRewardData<T::AccountId, BlockNumberFor<T>>,
        OptionQuery,
    >;

    /// Effective (already net of [`PendingSlashDebt`]) pending balance.
    #[pallet::storage]
    #[pallet::getter(fn pending_reward_balances)]
    pub type PendingRewardBalances<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    /// Lazy clawback applied to gross FIFO entries as they mature. This keeps
    /// account slashing O(1) instead of scanning an unbounded pending queue.
    #[pallet::storage]
    #[pallet::getter(fn pending_slash_debt)]
    pub type PendingSlashDebt<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    /// Currency-backed, matured rewards available to `claim_rewards`.
    #[pallet::storage]
    #[pallet::getter(fn claimable_rewards)]
    pub type ClaimableRewards<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn next_reward_id)]
    pub type NextRewardId<T: Config> = StorageValue<_, RewardId, ValueQuery>;

    /// Next FIFO reward id inspected by the maturity crank.
    #[pallet::storage]
    #[pallet::getter(fn maturity_cursor)]
    pub type MaturityCursor<T: Config> = StorageValue<_, RewardId, ValueQuery>;

    /// Monotonic unlock floor, allowing the crank to stop at its first
    /// not-yet-mature entry without starving a later eligible item.
    #[pallet::storage]
    #[pallet::getter(fn last_reward_unlock_at)]
    pub type LastRewardUnlockAt<T: Config> = StorageValue<_, BlockNumberFor<T>, ValueQuery>;

    /// Sum of every live [`EpochRewardPool`] entry. Together with
    /// `TotalRewardLiability` this is the amount the sovereign pot must back.
    #[pallet::storage]
    #[pallet::getter(fn total_epoch_pool_liability)]
    pub type TotalEpochPoolLiability<T: Config> = StorageValue<_, u128, ValueQuery>;

    /// Effective pending + claimable rewards (legacy IOUs excluded).
    #[pallet::storage]
    #[pallet::getter(fn total_reward_liability)]
    pub type TotalRewardLiability<T: Config> = StorageValue<_, u128, ValueQuery>;

    /// Cumulative observability counters used by conservation checks.
    #[pallet::storage]
    #[pallet::getter(fn total_rewards_claimed)]
    pub type TotalRewardsClaimed<T: Config> = StorageValue<_, u128, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn total_rewards_burned)]
    pub type TotalRewardsBurned<T: Config> = StorageValue<_, u128, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn reputation_scores)]
    pub type ReputationScores<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Cumulative number of slashes ever applied to an account. Kept for
    /// telemetry/dashboards; the applied-fraction ESCALATION uses a windowed
    /// count of RECENT slashes from [`SlashHistory`] instead (see
    /// `recent_slash_offences`), so a clean period resets the multiplier
    /// rather than escalating to the 80% cap forever (LOW-7).
    #[pallet::storage]
    #[pallet::getter(fn slash_count)]
    pub type SlashCount<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn slash_history)]
    pub type SlashHistory<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<SlashRecord, T::MaxSlashHistory>,
        ValueQuery,
    >;

    /// Raw storage key of the last `SlashHistory` entry visited by the
    /// v0→v1 multi-block rewrite. Absent once [`STORAGE_VERSION`] is current.
    #[pallet::storage]
    pub(crate) type SlashHistoryMigrateCursor<T: Config> =
        StorageValue<_, BoundedVec<u8, ConstU32<512>>, OptionQuery>;

    /// Highest epoch number that finished settling — informational only
    /// (telemetry / dashboards). NOT a gate: see [`SettledEpochs`].
    #[pallet::storage]
    #[pallet::getter(fn last_settled_epoch)]
    pub type LastSettledEpoch<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// Per-epoch "finished settling" marker (spec 23).
    ///
    /// Replaces the monotonic [`LastSettledEpoch`] watermark as the
    /// double-settlement gate. The epoch key is a per-task TRAINING epoch,
    /// and task epoch counters are independent: an established task can sit
    /// at epoch 50 while a freshly created task starts at epoch 1. A single
    /// global high-water mark therefore treated every epoch below the
    /// highest-ever-settled as done, permanently stranding the new task's
    /// contributions (their escrow already burned into the pool).
    #[pallet::storage]
    #[pallet::getter(fn settled_epoch)]
    pub type SettledEpochs<T: Config> = StorageMap<_, Blake2_128Concat, u32, bool, ValueQuery>;

    /// Per-(task, training-epoch) commitment gate. `SettledEpochs`
    /// only means the current contribution map for that epoch *number* has
    /// been drained; a later task that independently reaches the same
    /// training-epoch number must still be able to record. Once THIS task's
    /// epoch is marked here, further commitments for it are ignored.
    #[pallet::storage]
    #[pallet::getter(fn task_epoch_settled)]
    pub type TaskSettledEpochs<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        Blake2_128Concat,
        u32,
        bool,
        ValueQuery,
    >;

    /// Tasks that recorded a contribution for `epoch` since the last drain.
    /// Copied into [`TaskSettledEpochs`] when the epoch's contribution map
    /// becomes empty.
    #[pallet::storage]
    pub type EpochTouchedTasks<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        bool,
        ValueQuery,
    >;

    /// Number of touched training epochs for this task that have not yet
    /// crossed [`TaskSettledEpochs`]. This O(1) task-local guard lets callers
    /// prevent task teardown while reward settlement still owns task state.
    #[pallet::storage]
    #[pallet::getter(fn unsettled_reward_epochs_by_task)]
    pub type UnsettledRewardEpochsByTask<T: Config> =
        StorageMap<_, Blake2_128Concat, flchain_task_registry::TaskId, u32, ValueQuery>;

    /// Task-wide latch indicating that V2.1 chain verification wrote at least
    /// one exact shard outcome. This only blocks the legacy reporter; payout
    /// authorization comes from [`EpochSketchVerifiedShards`].
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_chain_verified)]
    pub type EpochSketchChainVerified<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // task training epoch
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        bool,
        ValueQuery,
    >;

    /// Funded reward pool per epoch. Credited exclusively by
    /// [`Pallet::on_verified_commitment`] drawing from task escrows; debited
    /// by settlement. Any residue (e.g. from slashed workers) is explicitly
    /// burned from the sovereign pot when the epoch finishes settling.
    #[pallet::storage]
    #[pallet::getter(fn epoch_reward_pool)]
    pub type EpochRewardPool<T: Config> = StorageMap<_, Blake2_128Concat, u32, u128, ValueQuery>;

    /// Tracks the number of verified commitments per worker for a given epoch.
    /// Maps (epoch, worker) to commitment count.
    #[pallet::storage]
    #[pallet::getter(fn epoch_worker_commitments)]
    pub type EpochWorkerCommitments<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, u32, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Per-task raw contribution components for `(task, epoch, worker)`.
    #[pallet::storage]
    #[pallet::getter(fn epoch_task_contributions)]
    pub type EpochTaskContributions<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // task training epoch
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        TaskContributionScore,
        OptionQuery,
    >;

    /// Maximum distinct tasks tracked per `(epoch, worker)`.
    pub type MaxEpochWorkerTasks = frame_support::traits::ConstU32<16>;

    /// Task ids this worker contributed to for an epoch; lets settlement
    /// subtract failed task components from the aggregate contribution.
    #[pallet::storage]
    #[pallet::getter(fn epoch_worker_tasks)]
    pub type EpochWorkerTasks<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<flchain_task_registry::TaskId, MaxEpochWorkerTasks>,
        ValueQuery,
    >;

    /// Set when a worker's distinct tasks for an epoch exceed
    /// [`MaxEpochWorkerTasks`]; the aggregate can then no longer be split
    /// per task at settlement.
    #[pallet::storage]
    #[pallet::getter(fn epoch_worker_tasks_overflow)]
    pub type EpochWorkerTasksOverflow<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Bounded settlement input index keyed by epoch and worker.
    ///
    /// Epoch settlement batches iterate this prefix and remove processed entries,
    /// so each batch reads at most `MaxRewardRecipients + 1` records.
    #[pallet::storage]
    #[pallet::getter(fn epoch_contributions)]
    pub type EpochContributions<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        ContributionScore<T::AccountId>,
        OptionQuery,
    >;

    /// Number of epochs with a live [`EpochContributions`] entry per worker.
    /// Settlement may still slash the worker bond for these, so
    /// task-registry's worker-unbond guard keeps the bond reserved.
    #[pallet::storage]
    #[pallet::getter(fn unsettled_epochs_by_worker)]
    pub type UnsettledEpochsByWorker<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    /// Last contribution key inspected by bounded reward settlement for an
    /// epoch.
    ///
    /// Unresolved audits deliberately leave their contribution in place. A
    /// fixed `iter_prefix().take(limit)` would therefore revisit the same
    /// blocked hash prefix forever and starve ready workers behind it. This
    /// cursor advances after every inspected entry (paid or deferred). Once
    /// the suffix is exhausted, the same call uses its remaining scan budget
    /// at the prefix beginning, so a full rotation never needs an unproductive
    /// extra crank. The AccountId is enough to reconstruct the full raw
    /// double-map key.
    #[pallet::storage]
    #[pallet::getter(fn epoch_settlement_cursor)]
    pub type EpochSettlementCursor<T: Config> =
        StorageMap<_, Blake2_128Concat, u32, T::AccountId, OptionQuery>;

    /// Live audit-failure exclusion per `(task, training epoch, worker)`.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failures)]
    pub type EpochAuditFailures<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // task training epoch
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        bool,
        ValueQuery,
    >;

    /// Terminal audit abstention per `(task, training epoch, worker)`.
    ///
    /// An inconclusive audit makes only that task contribution non-payable;
    /// unlike [`EpochAuditFailures`], it is never folded into audit stats,
    /// reliability or slashing. The marker remains live until the worker's
    /// epoch contribution is drained by settlement.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_inconclusive)]
    pub type EpochAuditInconclusive<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        bool,
        ValueQuery,
    >;

    /// O(1) indication that a worker has at least one live inconclusive task
    /// in this epoch. Settlement uses it to fail closed when
    /// [`EpochWorkerTasksOverflow`] means the individual task marker may no
    /// longer be present in the bounded task index.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_inconclusive_present)]
    pub type EpochAuditInconclusivePresent<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Per-(task, epoch, worker) marker that the AuditFailure penalty has
    /// already been applied for this task-epoch — either by the settlement
    /// flag gate or by the late-audit path in
    /// `FlPowObserver::on_audit_resolved`.
    ///
    /// Kept separate from [`EpochAuditFailures`] because that flag is removed
    /// together with the rest of the epoch worker state once a worker is
    /// slashed; this marker deliberately SURVIVES `remove_epoch_worker_state`
    /// so a batch of late audit verdicts for the same (task, epoch, worker)
    /// cannot stack slashes . Keyed by task as well as epoch because
    /// training-epoch counters are independent across tasks.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failure_slashed)]
    pub type EpochAuditFailureSlashed<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        bool,
        ValueQuery,
    >;

    /// Maximum distinct audit-failed tasks tracked per (epoch, worker).
    /// Exceeding it sets [`EpochAuditFailedTasksOverflow`] so omitted IDs
    /// cannot collect a second AuditFailure slash after settlement.
    pub type MaxAuditFailedTasksPerEpochWorker = frame_support::traits::ConstU32<16>;

    /// Tasks that produced an audit failure for `(epoch, worker)`. Settlement
    /// copies these into [`EpochAuditFailureSlashed`] so a late verdict for
    /// the same task does not double-slash, while a later task that happens
    /// to share the same training-epoch number can still be penalised —
    /// unless the tracker overflowed, in which case omitted IDs are covered
    /// by [`EpochAuditFailureOverflowSlashed`].
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failed_tasks)]
    pub type EpochAuditFailedTasks<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<flchain_task_registry::TaskId, MaxAuditFailedTasksPerEpochWorker>,
        ValueQuery,
    >;

    /// Overflow marker: set when a worker's distinct audit-failed tasks for
    /// an epoch exceeded [`MaxAuditFailedTasksPerEpochWorker`]. The extra
    /// task IDs are not in [`EpochAuditFailedTasks`], so settlement cannot
    /// copy them into [`EpochAuditFailureSlashed`]; [`mark_known_failed_tasks_slashed`]
    /// therefore also sets [`EpochAuditFailureOverflowSlashed`].
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failed_tasks_overflow)]
    pub type EpochAuditFailedTasksOverflow<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Settlement-time marker that the AuditFailure slash for this
    /// `(epoch, worker)` already covers overflowed (untracked) task IDs
    /// recorded in [`EpochAuditOverflowedTasks`] *before* that settlement.
    /// A late verdict for one of those omitted IDs must not slash again
    ///
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failure_overflow_slashed)]
    pub type EpochAuditFailureOverflowSlashed<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Task IDs that failed the BoundedVec tracker *before* settlement
    /// covered the overflow. Late verdicts for these IDs are treated as
    /// already penalised; a later task at the same epoch number is not
    ///
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_overflowed_task)]
    pub type EpochAuditOverflowedTasks<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, u32>,
            NMapKey<Blake2_128Concat, T::AccountId>,
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
        ),
        bool,
        ValueQuery,
    >;

    /// Resolved audit tallies `(passed, failed)` per (epoch, worker),
    /// fed by fl-pow's `on_audit_resolved` observer notifications (spec 14).
    /// Folded into the worker-local payout quality factor at
    /// settlement; `EpochAuditFailures` above stays the hard exclusion gate.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_stats)]
    pub type EpochAuditStats<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        (u32, u32),
        ValueQuery,
    >;

    /// Failed audit of an unindexed task with live aggregate reward liability.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failure_overflow_present)]
    pub type EpochAuditFailureOverflowPresent<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Maximum distinct V2 tasks tracked per (epoch, worker). Assignment is
    /// bounded per task and epochs are short, so this is generous. Exceeding
    /// it is an intentional boundary: the extra tasks are not tracked (and
    /// thus not round-gated), so [`EpochSketchTasksOverflow`] is set and
    /// settlement EXCLUDES the whole contribution from payout — a V2
    /// contribution with an unverifiable round gate must not settle. The
    /// worker is NOT slashed for overflowing: an honest worker may
    /// legitimately join more sketch tasks than the tracker holds.
    pub type MaxSketchTasksPerEpochWorker = frame_support::traits::ConstU32<16>;

    /// V2 (sketch-profile) tasks a worker contributed verified commitments to
    /// in an epoch (replaces the former `EpochRequiresSketch` boolean flag,
    /// spec 11 follow-up). Non-empty ⇔ the contribution "requires sketch";
    /// each listed task's aggregation round for the epoch must additionally
    /// be `Finalized` before settlement pays out.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_tasks)]
    pub type EpochSketchTasks<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<flchain_task_registry::TaskId, MaxSketchTasksPerEpochWorker>,
        ValueQuery,
    >;

    /// Exact shard commitments requiring V2 sketch verification for one
    /// `(task, training epoch, worker)`.
    ///
    /// The fl-pow observer guarantees uniqueness per shard. Keeping the shard
    /// ids here lets settlement prove that every counted commitment has its
    /// own finalized opening instead of inheriting a sibling shard's status.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_commitment_shards)]
    pub type EpochSketchCommitmentShards<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        BoundedVec<u16, <T as flchain_fl_pow::Config>::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    /// Shards whose finalized participant set contains this worker, keyed by
    /// `(task, training epoch, worker)`.
    ///
    /// Aggregation writes a shard only after that shard reaches `Finalized`;
    /// retries and dropped workers therefore cannot authorize its reward.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_verified_shards)]
    pub type EpochSketchVerifiedShards<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>,
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        BoundedVec<u16, <T as flchain_fl_pow::Config>::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    /// Overflow marker: set when a worker's distinct V2 sketch tasks exceed
    /// [`MaxSketchTasksPerEpochWorker`] or exact shard tracking exceeds
    /// fl-pow's commitment bound. Settlement then EXCLUDES the whole
    /// contribution (no silent settlement of unverifiable work) WITHOUT
    /// slashing the honest worker.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_tasks_overflow)]
    pub type EpochSketchTasksOverflow<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Legacy V2.0 sketch status and task-wide V2.1 telemetry per
    /// `(task, training epoch, worker)`. V2.1 payout authorization uses the
    /// exact [`EpochSketchVerifiedShards`] set instead.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_status)]
    pub type EpochSketchStatus<T: Config> = StorageNMap<
        _,
        (
            NMapKey<Blake2_128Concat, flchain_task_registry::TaskId>,
            NMapKey<Blake2_128Concat, u32>, // task training epoch
            NMapKey<Blake2_128Concat, T::AccountId>,
        ),
        SketchVerificationStatus,
        OptionQuery,
    >;

    /// Spec-34 currency backing attributed to each epoch reward pool.
    ///
    /// This deliberately remains separate from [`EpochRewardPool`]: pools
    /// carried over from the retired burn-and-IOU design have no entry here,
    /// so settlement cannot borrow newly deposited currency belonging to a
    /// different epoch (or mix a new draw into an old unbacked pool).
    #[pallet::storage]
    #[pallet::getter(fn backed_epoch_reward_pool)]
    pub type BackedEpochRewardPool<T: Config> =
        StorageMap<_, Blake2_128Concat, u32, u128, ValueQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        RewardFunded {
            account: T::AccountId,
            amount: u128,
        },
        RewardDistributed {
            account: T::AccountId,
            amount: u128,
            reputation: u32,
        },
        ReputationUpdated {
            account: T::AccountId,
            reputation: u32,
        },
        AccountSlashed {
            account: T::AccountId,
            amount: u128,
            applied_bps: u16,
            reason: SlashReason,
        },
        /// The account's reserved on-chain worker bond was slashed (burned) by
        /// `applied_bps` for `reason`.
        StakeSlashed {
            account: T::AccountId,
            applied_bps: u16,
            reason: SlashReason,
        },
        EpochRewardsSettled {
            epoch: u32,
            num_recipients: u32,
        },
        EpochSketchStatusRecorded {
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            account: T::AccountId,
            status: SketchVerificationStatus,
        },
        /// A terminal audit or aggregation-infrastructure abstention withheld
        /// this task contribution without attributing fault to the worker.
        AuditContributionWithheld {
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            account: T::AccountId,
        },
        /// Settlement converted backed epoch-pool funds into a delayed,
        /// slashable reward liability.
        RewardPending {
            reward_id: RewardId,
            account: T::AccountId,
            amount: u128,
            unlock_at: BlockNumberFor<T>,
            epoch: u32,
        },
        /// A pending reward crossed its maturity boundary and became
        /// claimable. `amount` is net of lazy pending slash debt.
        RewardMatured {
            reward_id: RewardId,
            account: T::AccountId,
            amount: u128,
            slashed_amount: u128,
        },
        RewardsClaimed {
            account: T::AccountId,
            amount: u128,
        },
        /// Real pot-backed liabilities burned by a worker penalty.
        BackedRewardsSlashed {
            account: T::AccountId,
            amount: u128,
            reason: SlashReason,
        },
        /// Backing drawn for an epoch but not awarded (quality discount,
        /// failed/withheld contribution, or underfilled pool) was explicitly
        /// burned instead of becoming an invisible pot surplus.
        EpochRewardResidueBurned {
            epoch: u32,
            amount: u128,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TooManyRecipients,
        /// Sketch statuses may only be reported by bonded aggregators.
        NotBondedAggregator,
        /// The legacy report path cannot overwrite a chain-verified
        /// `(task, epoch, worker)` sketch status.
        SketchStatusChainVerified,
        /// A sketch status cannot be recorded for a task contribution that was
        /// not admitted to this worker's bounded reward index.
        ContributionNotTracked,
        /// Call index 0 is retained only as a tombstone. Legacy ledger
        /// funding cannot create redeemable rewards.
        LegacyRewardFundingRetired,
        InvalidMaturityBatch,
        ZeroClaimAmount,
        InsufficientClaimableRewards,
        RewardIdOverflow,
        RewardPotInsolvent,
        /// The epoch's aggregate pool contains currency that was not drawn
        /// into the sovereign pot by the spec-34 funding path.
        EpochRewardPoolBackingMismatch,
        /// Only the live round leader of a shard the worker committed to may
        /// report a legacy V2.0 sketch status, and only for a worker whose
        /// commitments carry no V2.1 vector metadata.
        NotLegacySketchReporter,
        /// The epoch's aggregation round already reached a terminal outcome;
        /// legacy sketch statuses are frozen.
        SketchRoundTerminal,
        RewardsHalted,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn fund_account(
            origin: OriginFor<T>,
            _account: T::AccountId,
            _amount: u128,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Err(Error::<T>::LegacyRewardFundingRetired.into())
        }

        // Call indices 1 and 2 (`distribute_rewards`, `apply_epoch_reputation`)
        // were removed: Root must not allocate protocol rewards or reputation
        // directly. Rewards flow exclusively through settlement of on-chain
        // verified contributions.

        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(200_000_000, 0))]
        pub fn slash_account(
            origin: OriginFor<T>,
            account: T::AccountId,
            reason: SlashReason,
            epoch: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::slash_account_for_reason(account, reason, epoch);
            Ok(())
        }

        // Call indices 4, 5, 6 and 8 (`record_epoch_commitment`,
        // `record_epoch_contribution`, `record_epoch_audit_failure`,
        // `record_epoch_v2_contribution`) were removed: contributions and
        // audit outcomes are derived exclusively from fl-pow's verified
        // on-chain facts via the `FlPowObserver` implementation below. Root
        // cannot inject contributions or forge audit results.

        /// Report a legacy V2.0 sketch verification outcome for one
        /// `(task, epoch, worker)`.
        ///
        /// Only the bonded leader of the live round that aggregates the
        /// worker's shard may report, only for a worker whose commitments
        /// carry no V2.1 vector metadata, and only before the epoch's round
        /// is terminal (see [`Config::LegacySketchReporter`]).
        ///
        /// V2.1 rounds are chain-verified via
        /// [`Pallet::note_epoch_sketch_verified`]; this path cannot overwrite
        /// those statuses.
        #[pallet::call_index(9)]
        #[pallet::weight(Weight::from_parts(30_000_000, 0))]
        pub fn record_epoch_sketch_status(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            worker: T::AccountId,
            status: SketchVerificationStatus,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                flchain_task_registry::AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::NotBondedAggregator
            );
            ensure!(
                !EpochSketchChainVerified::<T>::get((task_id, epoch, &worker)),
                Error::<T>::SketchStatusChainVerified
            );
            ensure!(
                EpochTaskContributions::<T>::contains_key((task_id, epoch, &worker)),
                Error::<T>::ContributionNotTracked
            );
            ensure!(
                !T::RoundFinalized::is_finalized(task_id, epoch)
                    && !T::RoundFinalized::is_terminal_failure(task_id, epoch),
                Error::<T>::SketchRoundTerminal
            );
            ensure!(
                T::LegacySketchReporter::is_authorized(task_id, epoch, &worker, &who),
                Error::<T>::NotLegacySketchReporter
            );
            EpochSketchStatus::<T>::insert((task_id, epoch, &worker), status);
            Self::deposit_event(Event::EpochSketchStatusRecorded {
                task_id,
                epoch,
                account: worker,
                status,
            });
            Ok(())
        }

        /// Settle one epoch's rewards in bounded batches.
        ///
        /// Permissionless crank: any signed account (or Root) may drive
        /// settlement forward. The computation is fully determined by
        /// on-chain contribution state, so no trust in the caller is needed;
        /// double settlement is prevented by `LastSettledEpoch` and the
        /// removal of processed contribution entries.
        #[pallet::call_index(7)]
        #[pallet::weight({
            let n = (*max_recipients).min(T::MaxRewardRecipients::get()).max(1);
            // Per recipient, cleanup walks the union of three 16-entry task
            // indexes (worker, failed-audit and sketch tasks), never the
            // unbounded global EpochTouchedTasks prefix.
            let cleanup_tasks = 48u64;
            Weight::from_parts(150_000_000, 52 * 1024)
                .saturating_mul(u64::from(n))
                .saturating_add(T::DbWeight::get().reads_writes(
                    // Cursor + contribution walk, O(1) FL-PoW audit-finality
                    // counters, the three bounded task indexes, and the new
                    // finalized/terminal aggregation gates and exact committed
                    // /verified shard sets (at most four extra reads for each
                    // of 16 V2 task ids per recipient).
                    3u64.saturating_add(
                        u64::from(n).saturating_mul(89u64.saturating_add(cleanup_tasks)),
                    ),
                    u64::from(n)
                        .saturating_mul(
                            25u64.saturating_add(cleanup_tasks.saturating_mul(7)),
                        )
                        .saturating_add(3),
                ))
        })]
        #[frame_support::transactional]
        pub fn settle_epoch_rewards_batch(
            origin: OriginFor<T>,
            epoch: u32,
            max_recipients: u32,
        ) -> DispatchResult {
            ensure!(
                <T as Config>::RewardsActive::get(),
                Error::<T>::RewardsHalted
            );
            if ensure_root(origin.clone()).is_err() {
                ensure_signed(origin)?;
            }
            Self::ensure_epoch_reward_pool_backed(epoch)?;
            Self::ensure_reward_pot_solvent()?;
            Self::settle_epoch_rewards_batch_internal(epoch, max_recipients)?;
            Self::ensure_reward_pot_solvent()?;
            Ok(())
        }

        /// Convert a bounded FIFO prefix of backed pending rewards into
        /// claimable balances once their common chain-time delay has elapsed.
        #[pallet::call_index(10)]
        #[pallet::weight({
            let n = (*max_items).min(T::MaxMatureRewardsPerCall::get()).max(1);
            // Conservative hand estimate until target-hardware benchmarks:
            // each entry touches the FIFO item, account debt/pending/claimable
            // ledgers and global cursor/solvency state.
            Weight::from_parts(100_000_000, 16 * 1024)
                .saturating_mul(u64::from(n))
                .saturating_add(T::DbWeight::get().reads_writes(
                    7u64.saturating_mul(u64::from(n)).saturating_add(8),
                    6u64.saturating_mul(u64::from(n)).saturating_add(2),
                ))
        })]
        pub fn mature_rewards(origin: OriginFor<T>, max_items: u32) -> DispatchResult {
            ensure!(
                <T as Config>::RewardsActive::get(),
                Error::<T>::RewardsHalted
            );
            if ensure_root(origin.clone()).is_err() {
                ensure_signed(origin)?;
            }
            ensure!(max_items > 0, Error::<T>::InvalidMaturityBatch);
            Self::ensure_reward_pot_solvent()?;

            let limit = max_items.min(T::MaxMatureRewardsPerCall::get());
            let now = frame_system::Pallet::<T>::block_number();
            let next = NextRewardId::<T>::get();
            let mut cursor = MaturityCursor::<T>::get().min(next);
            let mut inspected = 0u32;

            while cursor < next && inspected < limit {
                let Some(pending) = PendingRewards::<T>::get(cursor) else {
                    cursor = cursor.saturating_add(1);
                    inspected = inspected.saturating_add(1);
                    continue;
                };

                // Unlocks are non-decreasing with reward id. Once the oldest
                // live item is not ready, no later item can be ready either.
                if now < pending.unlock_at {
                    break;
                }

                let debt = PendingSlashDebt::<T>::get(&pending.account);
                let applied_debt = debt.min(pending.amount);
                let matured = pending.amount.saturating_sub(applied_debt);

                PendingSlashDebt::<T>::mutate_exists(&pending.account, |maybe_debt| {
                    let remaining = maybe_debt.unwrap_or_default().saturating_sub(applied_debt);
                    *maybe_debt = (remaining > 0).then_some(remaining);
                });
                PendingRewardBalances::<T>::mutate_exists(&pending.account, |maybe_balance| {
                    let remaining = maybe_balance.unwrap_or_default().saturating_sub(matured);
                    *maybe_balance = (remaining > 0).then_some(remaining);
                });
                if matured > 0 {
                    ClaimableRewards::<T>::mutate(&pending.account, |balance| {
                        *balance = balance.saturating_add(matured);
                    });
                }
                PendingRewards::<T>::remove(cursor);
                Self::deposit_event(Event::RewardMatured {
                    reward_id: cursor,
                    account: pending.account,
                    amount: matured,
                    slashed_amount: applied_debt,
                });
                cursor = cursor.saturating_add(1);
                inspected = inspected.saturating_add(1);
            }

            MaturityCursor::<T>::put(cursor);
            Ok(())
        }

        /// Redeem matured, backed rewards into the caller's free balance.
        /// Ledger mutation and currency transfer are atomic, so a failed
        /// transfer cannot consume the claim.
        #[pallet::call_index(11)]
        #[pallet::weight(
            // Includes pot solvency reads, three reward-ledger updates and
            // the two-account currency transfer. Replace after benchmarking.
            Weight::from_parts(200_000_000, 32 * 1024)
                .saturating_add(T::DbWeight::get().reads_writes(10, 8))
        )]
        #[frame_support::transactional]
        pub fn claim_rewards(origin: OriginFor<T>, amount: u128) -> DispatchResult {
            ensure!(
                <T as Config>::RewardsActive::get(),
                Error::<T>::RewardsHalted
            );
            let who = ensure_signed(origin)?;
            ensure!(amount > 0, Error::<T>::ZeroClaimAmount);
            Self::ensure_reward_pot_solvent()?;
            ensure!(
                ClaimableRewards::<T>::get(&who) >= amount,
                Error::<T>::InsufficientClaimableRewards
            );

            ClaimableRewards::<T>::mutate_exists(&who, |maybe_balance| {
                let remaining = maybe_balance.unwrap_or_default().saturating_sub(amount);
                *maybe_balance = (remaining > 0).then_some(remaining);
            });
            TotalRewardLiability::<T>::mutate(|total| *total = total.saturating_sub(amount));
            TotalRewardsClaimed::<T>::mutate(|total| *total = total.saturating_add(amount));
            <T as Config>::Currency::transfer(
                &Self::reward_pot_account(),
                &who,
                amount,
                ExistenceRequirement::AllowDeath,
            )?;
            Self::deposit_event(Event::RewardsClaimed {
                account: who,
                amount,
            });
            Ok(())
        }
    }

    /// Slash-escalation window in *chain/session* epochs :
    /// only slashes recorded within this many [`Config::ChainEpoch`] ticks of
    /// the current one count toward `apply_slash`'s prior-offence multiplier.
    /// A worker's escalation resets after a clean period instead of climbing
    /// to the 80% cap and staying there forever.
    const SLASH_ESCALATION_WINDOW_EPOCHS: u32 = 10;
    /// Sentinel for pre-v1 slash records whose chain epoch is unknown.
    /// `recent_slash_offences` excludes it so a genesis-window upgrade
    /// cannot treat the entire retained history as "recent".
    pub(crate) const LEGACY_SLASH_CHAIN_EPOCH: u32 = u32::MAX;

    impl<T: Config> Pallet<T> {
        fn convert_legacy_slash_history(
            old: BoundedVec<super::LegacySlashRecord, T::MaxSlashHistory>,
        ) -> BoundedVec<SlashRecord, T::MaxSlashHistory> {
            BoundedVec::truncate_from(
                old.into_iter()
                    .map(|record| SlashRecord {
                        reason: record.reason,
                        amount: record.amount,
                        applied_bps: record.applied_bps,
                        epoch: record.epoch,
                        chain_epoch: LEGACY_SLASH_CHAIN_EPOCH,
                    })
                    .collect(),
            )
        }

        /// Rewrite a single account's `SlashHistory` if it is still in the
        /// pre-v1 4-field layout. A slash that lands before the batched
        /// walker reaches this key would otherwise decode-fail into the
        /// ValueQuery default and drop prior escalation records.
        pub(crate) fn ensure_slash_history_migrated(account: &T::AccountId) {
            if StorageVersion::get::<Pallet<T>>() >= STORAGE_VERSION {
                return;
            }
            let key = SlashHistory::<T>::hashed_key_for(account);
            let Some(raw) = frame_support::storage::unhashed::get_raw(&key) else {
                return;
            };
            if BoundedVec::<SlashRecord, T::MaxSlashHistory>::decode(&mut &raw[..]).is_ok() {
                return;
            }
            if let Ok(old) =
                BoundedVec::<super::LegacySlashRecord, T::MaxSlashHistory>::decode(&mut &raw[..])
            {
                SlashHistory::<T>::insert(account, Self::convert_legacy_slash_history(old));
            }
        }

        /// Rewrite at most [`SLASH_HISTORY_MIGRATE_LIMIT`] legacy
        /// `SlashHistory` values (4-field records) into the current 5-field
        /// layout. Walks raw storage order so each block resumes after the
        /// last visited key; the pallet version is bumped only when the
        /// prefix is exhausted.
        pub(crate) fn migrate_slash_history_batch() -> Weight {
            if StorageVersion::get::<Pallet<T>>() >= STORAGE_VERSION {
                return Weight::zero();
            }

            let prefix = SlashHistory::<T>::final_prefix();
            let mut previous: Vec<u8> = SlashHistoryMigrateCursor::<T>::get()
                .map(|cursor| cursor.into_inner())
                .unwrap_or_else(|| prefix.to_vec());

            let mut visited = 0u32;
            let mut rewritten = 0u32;
            let mut reads = 1u64;
            let mut writes = 0u64;
            let mut finished = false;

            while visited < SLASH_HISTORY_MIGRATE_LIMIT {
                match sp_io::storage::next_key(&previous) {
                    Some(next) if next.starts_with(&prefix) => {
                        visited = visited.saturating_add(1);
                        reads = reads.saturating_add(1);
                        if let Some(raw) = frame_support::storage::unhashed::get_raw(&next) {
                            reads = reads.saturating_add(1);
                            let already_new =
                                BoundedVec::<SlashRecord, T::MaxSlashHistory>::decode(
                                    &mut &raw[..],
                                )
                                .is_ok();
                            if !already_new
                                && let Ok(old) = BoundedVec::<
                                    super::LegacySlashRecord,
                                    T::MaxSlashHistory,
                                >::decode(
                                    &mut &raw[..]
                                )
                            {
                                let new_val = Self::convert_legacy_slash_history(old);
                                new_val.using_encoded(|bytes| {
                                    frame_support::storage::unhashed::put_raw(&next, bytes);
                                });
                                writes = writes.saturating_add(1);
                                rewritten = rewritten.saturating_add(1);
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
                SlashHistoryMigrateCursor::<T>::kill();
                STORAGE_VERSION.put::<Pallet<T>>();
                writes = writes.saturating_add(2);
            } else if let Ok(cursor) = BoundedVec::<u8, ConstU32<512>>::try_from(previous) {
                SlashHistoryMigrateCursor::<T>::put(cursor);
                writes = writes.saturating_add(1);
            }

            let _ = rewritten;
            T::DbWeight::get()
                .reads_writes(reads, writes)
                .saturating_add(Weight::from_parts(10_000, 0))
        }

        /// Deterministic sovereign account that owns all backing currency.
        pub fn reward_pot_account() -> T::AccountId {
            T::RewardPalletId::get().into_account_truncating()
        }

        pub fn reward_pot_balance() -> u128 {
            <T as Config>::Currency::free_balance(&Self::reward_pot_account())
        }

        pub fn backed_liability() -> u128 {
            TotalEpochPoolLiability::<T>::get().saturating_add(TotalRewardLiability::<T>::get())
        }

        /// True while at least one touched training epoch for `task_id` still
        /// owns reward settlement state.
        pub fn has_unsettled_task_rewards(task_id: flchain_task_registry::TaskId) -> bool {
            UnsettledRewardEpochsByTask::<T>::get(task_id) > 0
        }

        fn ensure_reward_pot_solvent() -> DispatchResult {
            ensure!(
                Self::reward_pot_balance() >= Self::backed_liability(),
                Error::<T>::RewardPotInsolvent
            );
            Ok(())
        }

        fn ensure_epoch_reward_pool_backed(epoch: u32) -> DispatchResult {
            ensure!(
                EpochRewardPool::<T>::get(epoch) == BackedEpochRewardPool::<T>::get(epoch),
                Error::<T>::EpochRewardPoolBackingMismatch
            );
            Ok(())
        }

        /// Compatibility view used by Rust callers during the transition.
        /// Legacy IOUs remain visible but only pending + claimable values are
        /// backed and redeemable after maturity.
        pub fn reward_balances(account: T::AccountId) -> u128 {
            RewardBalances::<T>::get(&account)
                .saturating_add(PendingRewardBalances::<T>::get(&account))
                .saturating_add(ClaimableRewards::<T>::get(&account))
        }

        pub fn balance_of(account: &T::AccountId) -> u128 {
            Self::reward_balances(account.clone())
        }

        fn enqueue_pending_reward(
            account: &T::AccountId,
            amount: u128,
            epoch: u32,
        ) -> Result<RewardId, DispatchError> {
            let reward_id = NextRewardId::<T>::get();
            let next = reward_id
                .checked_add(1)
                .ok_or(Error::<T>::RewardIdOverflow)?;
            let epoch_backing = BackedEpochRewardPool::<T>::get(epoch);
            let remaining_epoch_backing = epoch_backing
                .checked_sub(amount)
                .ok_or(Error::<T>::EpochRewardPoolBackingMismatch)?;
            let candidate_unlock = frame_system::Pallet::<T>::block_number()
                .saturating_add(T::RewardMaturityDelay::get());
            let unlock_at = candidate_unlock.max(LastRewardUnlockAt::<T>::get());

            PendingRewards::<T>::insert(
                reward_id,
                PendingRewardData {
                    account: account.clone(),
                    amount,
                    unlock_at,
                    epoch,
                },
            );
            PendingRewardBalances::<T>::mutate(account, |balance| {
                *balance = balance.saturating_add(amount);
            });
            TotalEpochPoolLiability::<T>::mutate(|total| {
                *total = total.saturating_sub(amount);
            });
            TotalRewardLiability::<T>::mutate(|total| {
                *total = total.saturating_add(amount);
            });
            BackedEpochRewardPool::<T>::insert(epoch, remaining_epoch_backing);
            NextRewardId::<T>::put(next);
            LastRewardUnlockAt::<T>::put(unlock_at);
            Self::deposit_event(Event::RewardPending {
                reward_id,
                account: account.clone(),
                amount,
                unlock_at,
                epoch,
            });
            Ok(reward_id)
        }

        /// Burn real sovereign-pot currency. Callers must reduce the matching
        /// liability first; the pot-solvency invariant guarantees no
        /// remainder. Dropping the negative imbalance is the explicit burn
        /// policy (there is no treasury pallet in this runtime).
        fn burn_reward_pot(amount: u128) -> u128 {
            if amount == 0 {
                return 0;
            }
            // Never burn currency still needed by either liability class. In
            // healthy state `available == amount` immediately after the
            // caller reduced its matching liability; the cap is a final
            // fail-closed guard against storage corruption/partial migration.
            let available = Self::reward_pot_balance().saturating_sub(Self::backed_liability());
            let requested = amount.min(available);
            let (imbalance, remainder) =
                <T as Config>::Currency::slash(&Self::reward_pot_account(), requested);
            drop(imbalance);
            let burned = requested.saturating_sub(remainder);
            TotalRewardsBurned::<T>::mutate(|total| *total = total.saturating_add(burned));
            burned
        }

        fn burn_epoch_pool_residue(epoch: u32) -> DispatchResult {
            Self::ensure_epoch_reward_pool_backed(epoch)?;
            let residue = EpochRewardPool::<T>::take(epoch);
            BackedEpochRewardPool::<T>::remove(epoch);
            if residue == 0 {
                return Ok(());
            }
            TotalEpochPoolLiability::<T>::mutate(|total| {
                *total = total.saturating_sub(residue);
            });
            let burned = Self::burn_reward_pot(residue);
            Self::deposit_event(Event::EpochRewardResidueBurned {
                epoch,
                amount: burned,
            });
            Ok(())
        }

        pub fn reputation_of(account: &T::AccountId) -> u32 {
            // Invariant: read the raw stored score; missing entries get the default.
            if ReputationScores::<T>::contains_key(account) {
                ReputationScores::<T>::get(account)
            } else {
                DEFAULT_REPUTATION
            }
        }

        /// Number of slashes recorded in the last
        /// [`SLASH_ESCALATION_WINDOW_EPOCHS`] *chain* epochs ending at
        /// `now_chain_epoch`. Training-epoch numbers are not comparable
        /// across tasks.
        pub(crate) fn recent_slash_offences(account: &T::AccountId, now_chain_epoch: u32) -> u32 {
            Self::ensure_slash_history_migrated(account);
            Self::slash_history(account)
                .iter()
                .filter(|record| {
                    record.chain_epoch != LEGACY_SLASH_CHAIN_EPOCH
                        && now_chain_epoch.saturating_sub(record.chain_epoch)
                            <= SLASH_ESCALATION_WINDOW_EPOCHS
                })
                .count() as u32
        }

        pub(crate) fn note_audit_failed_task(
            epoch: u32,
            worker: &T::AccountId,
            task_id: flchain_task_registry::TaskId,
        ) {
            EpochAuditFailedTasks::<T>::mutate(epoch, worker, |tasks| {
                if !tasks.contains(&task_id) && tasks.try_push(task_id).is_err() {
                    EpochAuditFailedTasksOverflow::<T>::insert(epoch, worker, true);
                    // Only IDs omitted BEFORE settlement are covered by
                    // the overflow slash. A post-settlement new task
                    // must still be penalised.
                    if !EpochAuditFailureOverflowSlashed::<T>::get(epoch, worker) {
                        EpochAuditOverflowedTasks::<T>::insert(
                            (epoch, worker.clone(), task_id),
                            true,
                        );
                    }
                }
            });
        }

        pub(crate) fn mark_task_audit_slashed(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            worker: &T::AccountId,
        ) {
            EpochAuditFailureSlashed::<T>::insert((task_id, epoch, worker.clone()), true);
        }

        pub(crate) fn mark_known_failed_tasks_slashed(epoch: u32, worker: &T::AccountId) {
            for task_id in EpochAuditFailedTasks::<T>::get(epoch, worker) {
                Self::mark_task_audit_slashed(task_id, epoch, worker);
            }
            if EpochAuditFailedTasksOverflow::<T>::get(epoch, worker) {
                EpochAuditFailureOverflowSlashed::<T>::insert(epoch, worker, true);
            }
        }

        /// Task ids with a live pre-settlement audit-failure flag for this
        /// `(epoch, worker)`.
        fn live_audit_failed_tasks(
            epoch: u32,
            worker: &T::AccountId,
        ) -> Vec<flchain_task_registry::TaskId> {
            EpochAuditFailedTasks::<T>::get(epoch, worker)
                .into_iter()
                .filter(|task_id| EpochAuditFailures::<T>::get((*task_id, epoch, worker)))
                .collect()
        }

        /// Task ids whose terminal audit outcome was inconclusive and whose
        /// contribution therefore must be withheld without worker-fault
        /// penalties.
        fn live_audit_inconclusive_tasks(
            epoch: u32,
            worker: &T::AccountId,
        ) -> Vec<flchain_task_registry::TaskId> {
            if !EpochAuditInconclusivePresent::<T>::get(epoch, worker) {
                return Vec::new();
            }
            EpochWorkerTasks::<T>::get(epoch, worker)
                .into_iter()
                .filter(|task_id| EpochAuditInconclusive::<T>::get((*task_id, epoch, worker)))
                .collect()
        }

        /// True when this (task, epoch, worker) has already been penalised —
        /// the per-task marker, or a settlement overflow slash that covered
        /// THIS omitted task ID (not every future task at the same epoch).
        pub(crate) fn audit_failure_already_penalized(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            worker: &T::AccountId,
        ) -> bool {
            EpochAuditFailureSlashed::<T>::get((task_id, epoch, worker.clone()))
                || (EpochAuditFailureOverflowSlashed::<T>::get(epoch, worker)
                    && EpochAuditOverflowedTasks::<T>::get((epoch, worker.clone(), task_id)))
        }

        pub(crate) fn slash_account_for_reason(
            account: T::AccountId,
            reason: SlashReason,
            epoch: u32,
        ) {
            // Migrate this account first: `recent_slash_offences` and the
            // mutate below both decode as the 5-field record. A still-legacy
            // value would fail-decode to empty and drop prior slashes.
            Self::ensure_slash_history_migrated(&account);
            let prior_offences = Self::recent_slash_offences(&account, T::ChainEpoch::get());
            // The pre-pot ledger remains frozen, but retains the historical
            // percentage reduction semantics for compatibility/telemetry.
            let legacy_balance = RewardBalances::<T>::get(&account);
            let outcome = apply_slash(legacy_balance, &reason, prior_offences);
            RewardBalances::<T>::insert(&account, outcome.remaining_balance);

            // Apply the same percentage to effective pending + claimable
            // backed rewards. Compute the deduction ONCE over
            // their sum so splitting a small balance across the two buckets
            // cannot gain a rounding unit. Pending is debited first; its FIFO
            // entries stay gross and debt is consumed lazily at maturity,
            // keeping this path O(1).
            let pending_balance = PendingRewardBalances::<T>::get(&account);
            let claimable_balance = ClaimableRewards::<T>::get(&account);
            let backed_slashed = pending_balance
                .saturating_add(claimable_balance)
                .saturating_mul(outcome.applied_bps as u128)
                .saturating_div(10_000);
            let pending_slashed = backed_slashed.min(pending_balance);
            let claimable_slashed = backed_slashed.saturating_sub(pending_slashed);
            if pending_slashed > 0 {
                PendingRewardBalances::<T>::insert(
                    &account,
                    pending_balance.saturating_sub(pending_slashed),
                );
                PendingSlashDebt::<T>::mutate(&account, |debt| {
                    *debt = debt.saturating_add(pending_slashed);
                });
            }
            if claimable_slashed > 0 {
                ClaimableRewards::<T>::insert(
                    &account,
                    claimable_balance.saturating_sub(claimable_slashed),
                );
            }
            if backed_slashed > 0 {
                TotalRewardLiability::<T>::mutate(|total| {
                    *total = total.saturating_sub(backed_slashed);
                });
                // Because only reward liability was reduced, burning this
                // exact amount leaves the epoch-pool backing untouched.
                let burned = Self::burn_reward_pot(backed_slashed);
                Self::deposit_event(Event::BackedRewardsSlashed {
                    account: account.clone(),
                    amount: burned,
                    reason,
                });
            }
            SlashCount::<T>::insert(&account, Self::slash_count(&account).saturating_add(1));

            // Slash the reserved on-chain worker bond by the same fraction, so a
            // worker with zero internal reward balance still faces a real
            // economic penalty (the slashed stake is burned). This is the fix for
            // "slashing only burns internal ledger balances → cheating is not
            // negative-EV".
            let reserved =
                <T as Config>::Currency::reserved_balance_named(&WORKER_RESERVE_ID, &account);
            if !reserved.is_zero() && outcome.applied_bps > 0 {
                let fraction = Perbill::from_rational(outcome.applied_bps as u32, 10_000u32);
                let stake_slash = fraction * reserved;
                if !stake_slash.is_zero() {
                    let (_imbalance, _remainder) = <T as Config>::Currency::slash_reserved_named(
                        &WORKER_RESERVE_ID,
                        &account,
                        stake_slash,
                    );
                    Self::deposit_event(Event::StakeSlashed {
                        account: account.clone(),
                        applied_bps: outcome.applied_bps,
                        reason,
                    });
                }
            }

            // Invariant: slash the raw stored score without a default floor.
            let current_reputation = Self::reputation_of(&account);
            let updated_reputation = current_reputation.saturating_sub(reason.reputation_penalty());
            ReputationScores::<T>::insert(&account, updated_reputation);

            SlashHistory::<T>::mutate(&account, |history| {
                let record = SlashRecord {
                    reason,
                    amount: outcome.slashed_amount.saturating_add(backed_slashed),
                    applied_bps: outcome.applied_bps,
                    epoch,
                    chain_epoch: T::ChainEpoch::get(),
                };
                if history.try_push(record.clone()).is_err() {
                    let _ = history.remove(0);
                    let _ = history.try_push(record);
                }
            });

            Self::deposit_event(Event::AccountSlashed {
                account,
                amount: outcome.slashed_amount.saturating_add(backed_slashed),
                applied_bps: outcome.applied_bps,
                reason,
            });
        }

        pub(crate) fn record_contribution_internal(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            worker: T::AccountId,
            total_samples: u32,
            total_steps: u32,
            shard_coverage: u32,
            quality_score: u32,
        ) -> bool {
            // Establish the bounded per-worker task index BEFORE creating any
            // per-task reward state. If a seventeenth distinct task arrives,
            // keep the aggregate accounting so settlement can fail the whole
            // worker epoch closed, but do not create an unindexable task value
            // that would require a global EpochTouchedTasks scan to reclaim.
            let task_tracked = EpochWorkerTasks::<T>::mutate(epoch, &worker, |tasks| {
                if tasks.contains(&task_id) || tasks.try_push(task_id).is_ok() {
                    true
                } else {
                    EpochWorkerTasksOverflow::<T>::insert(epoch, &worker, true);
                    false
                }
            });
            EpochWorkerCommitments::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
            });
            if task_tracked {
                EpochTaskContributions::<T>::mutate((task_id, epoch, &worker), |maybe_score| {
                    let mut score = maybe_score.take().unwrap_or(TaskContributionScore {
                        total_samples: 0,
                        total_steps: 0,
                        commitment_count: 0,
                        shard_coverage: 0,
                        quality_score: 0,
                    });
                    let prior_commitments = score.commitment_count;
                    score.total_samples = score.total_samples.saturating_add(total_samples);
                    score.total_steps = score.total_steps.saturating_add(total_steps);
                    score.commitment_count = score.commitment_count.saturating_add(1);
                    score.shard_coverage = score.shard_coverage.saturating_add(shard_coverage);
                    score.quality_score = if prior_commitments == 0 {
                        quality_score.min(10_000)
                    } else {
                        let total_quality = (score.quality_score as u64)
                            .saturating_mul(prior_commitments as u64)
                            .saturating_add(quality_score.min(10_000) as u64);
                        total_quality
                            .saturating_div(score.commitment_count as u64)
                            .min(10_000) as u32
                    };
                    *maybe_score = Some(score);
                });
            }
            if !EpochContributions::<T>::contains_key(epoch, &worker) {
                UnsettledEpochsByWorker::<T>::mutate(&worker, |count| {
                    *count = count.saturating_add(1);
                });
            }
            EpochContributions::<T>::mutate(epoch, &worker, |maybe_score| {
                let mut score = maybe_score.take().unwrap_or(ContributionScore {
                    account: worker.clone(),
                    total_samples: 0,
                    total_steps: 0,
                    commitment_count: 0,
                    shard_coverage: 0,
                    quality_score: 10_000,
                    // Filled at settlement: audit stats, reliability snapshot,
                    // clipped loss delta, alignment.
                    audit_passes: 0,
                    audit_failures: 0,
                    reliability_bps: 0,
                    loss_delta_milli: 0,
                    alignment_bps: 0,
                });
                let prior_commitments = score.commitment_count;
                score.total_samples = score.total_samples.saturating_add(total_samples);
                score.total_steps = score.total_steps.saturating_add(total_steps);
                score.commitment_count = score.commitment_count.saturating_add(1);
                score.shard_coverage = score.shard_coverage.saturating_add(shard_coverage);
                score.quality_score = if prior_commitments == 0 {
                    quality_score.min(10_000)
                } else {
                    let total_quality = (score.quality_score as u64)
                        .saturating_mul(prior_commitments as u64)
                        .saturating_add(quality_score.min(10_000) as u64);
                    total_quality
                        .saturating_div(score.commitment_count as u64)
                        .min(10_000) as u32
                };
                *maybe_score = Some(score);
            });
            task_tracked
        }

        /// Union of every bounded task index that can own ephemeral
        /// per-worker reward state. Each source is capped at 16, so cleanup is
        /// at most 48 candidates regardless of the global number of tasks that
        /// happen to share this training-epoch number.
        fn indexed_epoch_worker_tasks(
            epoch: u32,
            account: &T::AccountId,
        ) -> Vec<flchain_task_registry::TaskId> {
            let mut tasks: Vec<flchain_task_registry::TaskId> = Vec::new();
            for task_id in EpochWorkerTasks::<T>::get(epoch, account)
                .into_iter()
                .chain(EpochAuditFailedTasks::<T>::get(epoch, account))
                .chain(EpochSketchTasks::<T>::get(epoch, account))
            {
                if !tasks.contains(&task_id) {
                    tasks.push(task_id);
                }
            }
            tasks
        }

        /// O(1) worker-unbond gate: an epoch contribution awaiting settlement.
        pub fn has_unsettled_contributions(worker: &T::AccountId) -> bool {
            UnsettledEpochsByWorker::<T>::get(worker) > 0
        }

        pub(crate) fn remove_epoch_worker_state(epoch: u32, account: &T::AccountId) {
            for task_id in Self::indexed_epoch_worker_tasks(epoch, account) {
                EpochAuditFailures::<T>::remove((task_id, epoch, account.clone()));
                EpochAuditInconclusive::<T>::remove((task_id, epoch, account.clone()));
                EpochSketchStatus::<T>::remove((task_id, epoch, account.clone()));
                EpochSketchChainVerified::<T>::remove((task_id, epoch, account.clone()));
                EpochSketchCommitmentShards::<T>::remove((task_id, epoch, account.clone()));
                EpochSketchVerifiedShards::<T>::remove((task_id, epoch, account.clone()));
                EpochTaskContributions::<T>::remove((task_id, epoch, account.clone()));
            }
            EpochAuditStats::<T>::remove(epoch, account);
            EpochAuditFailureOverflowPresent::<T>::remove(epoch, account);
            EpochAuditInconclusivePresent::<T>::remove(epoch, account);
            EpochSketchTasks::<T>::remove(epoch, account);
            EpochSketchTasksOverflow::<T>::remove(epoch, account);
            EpochWorkerTasks::<T>::remove(epoch, account);
            EpochWorkerTasksOverflow::<T>::remove(epoch, account);
            EpochAuditFailedTasks::<T>::remove(epoch, account);
            EpochAuditFailedTasksOverflow::<T>::remove(epoch, account);
            if EpochContributions::<T>::take(epoch, account).is_some() {
                UnsettledEpochsByWorker::<T>::mutate_exists(account, |maybe_count| {
                    let remaining = maybe_count.unwrap_or_default().saturating_sub(1);
                    *maybe_count = (remaining > 0).then_some(remaining);
                });
            }
            EpochWorkerCommitments::<T>::remove(epoch, account);
            // Idempotency markers survive so late audit verdicts cannot stack
            // slashes for an already-settled `(task, epoch, worker)`.
        }

        /// Copy at most `limit` touched tasks into [`TaskSettledEpochs`] and
        /// consume their alignment. Returns true once the prefix is empty
        /// and the epoch-number gate can close.
        fn mark_epoch_settled(epoch: u32, limit: u32) -> bool {
            let bound = limit.max(1);
            let tasks: Vec<flchain_task_registry::TaskId> =
                EpochTouchedTasks::<T>::iter_prefix(epoch)
                    .take(bound as usize)
                    .map(|(task_id, _)| task_id)
                    .collect();
            for task_id in tasks {
                TaskSettledEpochs::<T>::insert(task_id, epoch, true);
                T::Alignment::consume_alignment(task_id, epoch);
                EpochTouchedTasks::<T>::remove(epoch, task_id);
                UnsettledRewardEpochsByTask::<T>::mutate_exists(task_id, |maybe_count| {
                    let remaining = maybe_count.unwrap_or_default().saturating_sub(1);
                    *maybe_count = (remaining > 0).then_some(remaining);
                });
            }
            if EpochTouchedTasks::<T>::iter_prefix(epoch).next().is_some() {
                return false;
            }
            SettledEpochs::<T>::insert(epoch, true);
            LastSettledEpoch::<T>::mutate(|last| *last = (*last).max(epoch));
            true
        }

        fn settle_epoch_rewards_batch_internal(
            prev_epoch: u32,
            max_recipients: u32,
        ) -> Result<u32, DispatchError> {
            ensure!(
                <T as Config>::RewardsActive::get(),
                Error::<T>::RewardsHalted
            );
            Self::ensure_epoch_reward_pool_backed(prev_epoch)?;
            Self::ensure_reward_pot_solvent()?;
            if prev_epoch == 0 || SettledEpochs::<T>::get(prev_epoch) {
                return Ok(0);
            }

            let limit = max_recipients.min(T::MaxRewardRecipients::get()).max(1) as usize;
            let resume = EpochSettlementCursor::<T>::get(prev_epoch);
            let mut inspected: Vec<(T::AccountId, ContributionScore<T::AccountId>)> =
                match resume.as_ref() {
                    Some(last) => EpochContributions::<T>::iter_prefix_from(
                        prev_epoch,
                        EpochContributions::<T>::hashed_key_for(prev_epoch, last),
                    )
                    .take(limit)
                    .collect(),
                    None => EpochContributions::<T>::iter_prefix(prev_epoch)
                        .take(limit)
                        .collect(),
                };
            if resume.is_some() && inspected.len() < limit {
                // `iter_prefix_from` starts strictly after the cursor's raw
                // key. Spend only the unused part of this call's bound on the
                // prefix. Stop when reaching the first suffix entry: when the
                // map has fewer entries than `limit`, blindly taking the
                // remaining budget would otherwise inspect/pay suffix entries
                // twice in one call.
                let first_suffix = inspected.first().map(|(account, _)| account.clone());
                for entry in EpochContributions::<T>::iter_prefix(prev_epoch) {
                    if first_suffix.as_ref() == Some(&entry.0) || inspected.len() >= limit {
                        break;
                    }
                    inspected.push(entry);
                }
            }
            if let Some((last, _)) = inspected.last() {
                EpochSettlementCursor::<T>::insert(prev_epoch, last);
            } else {
                EpochSettlementCursor::<T>::remove(prev_epoch);
            }
            let contributions: Vec<ContributionScore<T::AccountId>> = inspected
                .into_iter()
                .filter_map(|(_, score)| {
                    // The batch bound counts inspected entries, including
                    // deferred ones, so the caller cannot scan an
                    // unbounded prefix looking for a preferred payout set.
                    // A blocked entry remains stored and prevents the
                    // epoch from being marked settled; ready workers in
                    // the same bounded batch may still progress.
                    (score.commitment_count > 0
                        && !T::AuditFinality::has_unresolved(prev_epoch, &score.account))
                    .then_some(score)
                })
                .collect();

            if contributions.is_empty() {
                if EpochContributions::<T>::iter_prefix(prev_epoch)
                    .next()
                    .is_none()
                {
                    EpochSettlementCursor::<T>::remove(prev_epoch);
                    if Self::mark_epoch_settled(prev_epoch, limit as u32) {
                        Self::burn_epoch_pool_residue(prev_epoch)?;
                    }
                    Self::deposit_event(Event::EpochRewardsSettled {
                        epoch: prev_epoch,
                        num_recipients: 0,
                    });
                }
                return Ok(0);
            }

            // Eligible entries carry the tasks that failed so scoring can be
            // recomputed over the worker's clean tasks only.
            let mut eligible_contributions: Vec<(ContributionScore<T::AccountId>, Vec<TaskId>)> =
                Vec::new();
            for contribution in contributions.into_iter() {
                let account = contribution.account.clone();
                let (has_pending_v2_round, terminal_v2_tasks) =
                    Self::v2_round_gate(prev_epoch, &account);
                if has_pending_v2_round {
                    // A non-terminal aggregation round is infrastructure work
                    // still in progress. Preserve every worker/task component
                    // so a later crank can decide it from terminal chain state;
                    // absence of Finalized is never worker evidence.
                    continue;
                }
                let audit_failed = Self::live_audit_failed_tasks(prev_epoch, &account);
                let has_inconclusive =
                    EpochAuditInconclusivePresent::<T>::get(prev_epoch, &account);
                let audit_inconclusive = Self::live_audit_inconclusive_tasks(prev_epoch, &account);
                let task_index_overflow = EpochWorkerTasksOverflow::<T>::get(prev_epoch, &account);
                if task_index_overflow {
                    // A contribution spanning more than 16 distinct tasks
                    // cannot be partitioned safely. The admission path keeps
                    // aggregate accounting but never creates per-task state
                    // for the omitted task, so bounded cleanup remains exact.
                    // Fail the entire worker epoch closed without treating the
                    // overflow itself as worker fault. A separately proven
                    // audit failure is still penalized once.
                    let (_, audit_failures) = EpochAuditStats::<T>::get(prev_epoch, &account);
                    if !audit_failed.is_empty()
                        || audit_failures > 0
                        || EpochAuditFailureOverflowPresent::<T>::get(prev_epoch, &account)
                    {
                        Self::mark_known_failed_tasks_slashed(prev_epoch, &account);
                        // Untracked failed-task IDs are recorded in
                        // EpochAuditOverflowedTasks by the observer. This
                        // worker-level marker makes their late duplicate
                        // verdicts idempotent after the single slash below.
                        EpochAuditFailureOverflowSlashed::<T>::insert(prev_epoch, &account, true);
                        Self::slash_account_for_reason(
                            account.clone(),
                            SlashReason::AuditFailure,
                            prev_epoch,
                        );
                    }
                    Self::remove_epoch_worker_state(prev_epoch, &account);
                    continue;
                }
                if has_inconclusive && audit_inconclusive.is_empty() {
                    // `Present` without an indexed marker is conservative
                    // legacy/corrupt state. No task component can be identified,
                    // so withhold the whole worker epoch without slashing.
                    Self::remove_epoch_worker_state(prev_epoch, &account);
                    continue;
                }
                let sketch_overflow = EpochSketchTasksOverflow::<T>::get(prev_epoch, &account);
                if sketch_overflow && audit_failed.is_empty() {
                    // Overflowed sketch-task tracking cannot be settled per
                    // task, so exclude without punishing an honest worker.
                    Self::remove_epoch_worker_state(prev_epoch, &account);
                    continue;
                }
                let sketch_exclusions = Self::v2_sketch_exclusions(prev_epoch, &account);
                let mut excluded_tasks = audit_failed.clone();
                for task_id in audit_inconclusive.iter() {
                    if !excluded_tasks.contains(task_id) {
                        excluded_tasks.push(*task_id);
                    }
                }
                for task_id in terminal_v2_tasks.iter() {
                    if !excluded_tasks.contains(task_id) {
                        excluded_tasks.push(*task_id);
                    }
                    Self::deposit_event(Event::AuditContributionWithheld {
                        task_id: *task_id,
                        epoch: prev_epoch,
                        account: account.clone(),
                    });
                }
                for (task_id, reason) in sketch_exclusions.iter() {
                    if !excluded_tasks.contains(task_id) {
                        excluded_tasks.push(*task_id);
                    }
                    if reason.is_none() {
                        Self::deposit_event(Event::AuditContributionWithheld {
                            task_id: *task_id,
                            epoch: prev_epoch,
                            account: account.clone(),
                        });
                    }
                }

                if !excluded_tasks.is_empty() {
                    if !audit_failed.is_empty() {
                        // Mark failed tasks BEFORE slashing so a later
                        // duplicate verdict cannot stack another penalty.
                        Self::mark_known_failed_tasks_slashed(prev_epoch, &account);
                        Self::slash_account_for_reason(
                            account.clone(),
                            SlashReason::AuditFailure,
                            prev_epoch,
                        );
                    } else if let Some(reason) = sketch_exclusions
                        .iter()
                        .find_map(|(_, reason)| *reason)
                    {
                        Self::slash_account_for_reason(account.clone(), reason, prev_epoch);
                    }
                    match Self::clean_task_contribution(
                        prev_epoch,
                        &account,
                        contribution,
                        &excluded_tasks,
                    ) {
                        Some(clean) => eligible_contributions.push((clean, excluded_tasks)),
                        None => Self::remove_epoch_worker_state(prev_epoch, &account),
                    }
                } else {
                    eligible_contributions.push((contribution, Vec::new()));
                }
            }

            if eligible_contributions.is_empty() {
                if EpochContributions::<T>::iter_prefix(prev_epoch)
                    .next()
                    .is_none()
                    && Self::mark_epoch_settled(prev_epoch, limit as u32)
                {
                    Self::burn_epoch_pool_residue(prev_epoch)?;
                }
                Self::deposit_event(Event::EpochRewardsSettled {
                    epoch: prev_epoch,
                    num_recipients: 0,
                });
                return Ok(0);
            }

            // Complete the scoring inputs before paying, averaged only over
            // each worker's clean tasks.
            let max_delta_milli = T::MaxLossDeltaMilli::get();
            for (contribution, failed_tasks) in eligible_contributions.iter_mut() {
                let (passes, failures) =
                    EpochAuditStats::<T>::get(prev_epoch, &contribution.account);
                contribution.audit_passes = passes;
                contribution.audit_failures = failures;
                contribution.reliability_bps =
                    flchain_task_registry::WorkerCapabilities::<T>::get(&contribution.account)
                        .map(|worker| worker.reliability_bps)
                        .unwrap_or_else(|| {
                            <T as flchain_task_registry::Config>::InitialWorkerReliabilityBps::get()
                        })
                        .min(10_000);

                let clean_sketch_tasks: Vec<TaskId> =
                    EpochSketchTasks::<T>::get(prev_epoch, &contribution.account)
                        .into_iter()
                        .filter(|task_id| !failed_tasks.contains(task_id))
                        .collect();

                let max_delta = max_delta_milli.max(1) as i64;
                let mut delta_sum: i64 = 0;
                let mut delta_count: i64 = 0;
                for task_id in clean_sketch_tasks.iter() {
                    if let Some(delta) = T::RoundLoss::loss_delta_milli(*task_id, prev_epoch) {
                        delta_sum =
                            delta_sum.saturating_add((delta as i64).clamp(-max_delta, max_delta));
                        delta_count += 1;
                    }
                }
                contribution.loss_delta_milli = if delta_count > 0 {
                    (delta_sum / delta_count) as i32
                } else {
                    0
                };

                // S5: alignment is averaged over clean sketch tasks; missing
                // signal remains neutral, not zero.
                let mut align_sum: i64 = 0;
                let mut align_count: i64 = 0;
                for task_id in clean_sketch_tasks.iter() {
                    if let Some(alignment) =
                        T::Alignment::alignment_bps(*task_id, prev_epoch, &contribution.account)
                    {
                        align_sum = align_sum.saturating_add(alignment as i64);
                        align_count += 1;
                    }
                }
                contribution.alignment_bps = if align_count > 0 {
                    (align_sum / align_count) as i32
                } else {
                    10_000
                };
            }

            // Invariant: payout amount is worker-local and batch-size independent.
            eligible_contributions
                .sort_by(|(left, _), (right, _)| left.account.cmp(&right.account));
            let mut pool_remaining = EpochRewardPool::<T>::get(prev_epoch);
            let mut num_recipients = 0u32;
            for (entry, _) in eligible_contributions.iter() {
                let quality = quality_factor_bps(entry, max_delta_milli);
                let reward = T::BaseRewardPerCommitment::get()
                    .saturating_mul(entry.commitment_count as u128)
                    .saturating_mul(quality as u128)
                    .saturating_div(10_000)
                    .min(pool_remaining);
                pool_remaining = pool_remaining.saturating_sub(reward);
                let account = entry.account.clone();

                if reward > 0 {
                    Self::enqueue_pending_reward(&account, reward, prev_epoch)?;
                }

                // Invariant: reputation uses the worker's batch-size-independent
                // quality factor and the raw stored score.
                let contribution_score = quality.min(MAX_REPUTATION);
                let current = Self::reputation_of(&account);
                let updated = update_reputation(current, contribution_score, false);
                ReputationScores::<T>::insert(&account, updated.min(MAX_REPUTATION));

                Self::deposit_event(Event::RewardDistributed {
                    account: account.clone(),
                    amount: reward,
                    reputation: updated,
                });
                Self::remove_epoch_worker_state(prev_epoch, &account);
                num_recipients = num_recipients.saturating_add(1);
            }
            EpochRewardPool::<T>::insert(prev_epoch, pool_remaining);

            if EpochContributions::<T>::iter_prefix(prev_epoch)
                .next()
                .is_none()
            {
                EpochSettlementCursor::<T>::remove(prev_epoch);
                if Self::mark_epoch_settled(prev_epoch, limit as u32) {
                    // Funding not awarded is an explicit currency burn, not
                    // an invisible sovereign-pot surplus.
                    Self::burn_epoch_pool_residue(prev_epoch)?;
                }
            }
            Self::deposit_event(Event::EpochRewardsSettled {
                epoch: prev_epoch,
                num_recipients,
            });

            Ok(num_recipients)
        }

        /// Record an on-chain-verified V2.1 sketch status for one
        /// `(task, epoch, shard, worker)`. Idempotent; chain-owned so the
        /// legacy bonded-aggregator path cannot overwrite it.
        pub fn note_epoch_sketch_verified(
            task_id: flchain_task_registry::TaskId,
            epoch: u32,
            shard_index: u16,
            worker: &T::AccountId,
        ) {
            // A task omitted after the bounded worker-task index overflow has
            // no reward-side per-task contribution by construction. Do not
            // create an orphan sketch status that bounded settlement cannot
            // reclaim.
            if !EpochTaskContributions::<T>::contains_key((task_id, epoch, worker)) {
                return;
            }
            if !EpochSketchCommitmentShards::<T>::get((task_id, epoch, worker))
                .contains(&shard_index)
            {
                // A finalization callback cannot create reward authority for
                // a shard the worker never committed to.
                return;
            }
            let inserted = EpochSketchVerifiedShards::<T>::mutate(
                (task_id, epoch, worker),
                |shards| {
                    if shards.contains(&shard_index) {
                        return false;
                    }
                    if shards.try_push(shard_index).is_err() {
                        EpochSketchTasksOverflow::<T>::insert(epoch, worker, true);
                        return false;
                    }
                    true
                },
            );
            if !inserted {
                return;
            }
            let status = SketchVerificationStatus::Verified;
            EpochSketchChainVerified::<T>::insert((task_id, epoch, worker), true);
            if EpochSketchStatus::<T>::get((task_id, epoch, worker)) == Some(status) {
                return;
            }
            EpochSketchStatus::<T>::insert((task_id, epoch, worker), status);
            Self::deposit_event(Event::EpochSketchStatusRecorded {
                task_id,
                epoch,
                account: worker.clone(),
                status,
            });
        }

        /// Return task exclusions and their attributable reason. `None` means
        /// legacy/in-flight state lacks exact shard evidence: withhold without
        /// turning unknown state into worker fault.
        fn v2_sketch_exclusions(
            epoch: u32,
            account: &T::AccountId,
        ) -> Vec<(flchain_task_registry::TaskId, Option<SlashReason>)> {
            let sketch_tasks = EpochSketchTasks::<T>::get(epoch, account);
            let mut exclusions = Vec::new();

            for task_id in sketch_tasks.iter() {
                // Non-finalized tasks were either deferred or classified as
                // terminal infrastructure failures by `v2_round_gate`; neither
                // state is proof of worker misconduct.
                if !T::RoundFinalized::is_finalized(*task_id, epoch) {
                    continue;
                }
                let exclusion = if EpochSketchChainVerified::<T>::get((*task_id, epoch, account)) {
                    let committed =
                        EpochSketchCommitmentShards::<T>::get((*task_id, epoch, account));
                    let verified =
                        EpochSketchVerifiedShards::<T>::get((*task_id, epoch, account));
                    if committed.is_empty() {
                        // A pre-spec-55 chain latch has no exact shard record.
                        // It cannot authorize payout or prove worker fault.
                        Some(None)
                    } else if committed.iter().all(|shard| verified.contains(shard)) {
                        None
                    } else {
                        Some(Some(SlashReason::MissingSketchOpening))
                    }
                } else {
                    // Legacy V2.0 has no chain-verifiable openings and keeps
                    // the bonded-reporter task-wide status until retirement.
                    match EpochSketchStatus::<T>::get((*task_id, epoch, account)) {
                        Some(SketchVerificationStatus::Verified) => None,
                        Some(SketchVerificationStatus::SketchMismatch) => {
                            Some(Some(SlashReason::SketchMismatch))
                        }
                        Some(SketchVerificationStatus::PayloadInconsistency) => {
                            Some(Some(SlashReason::PayloadInconsistency))
                        }
                        Some(SketchVerificationStatus::MissingOpening) | None => {
                            Some(Some(SlashReason::MissingSketchOpening))
                        }
                    }
                };
                if let Some(reason) = exclusion {
                    exclusions.push((*task_id, reason));
                }
            }
            exclusions
        }

        /// Return `(has_pending_round, terminal_failures)` for this worker's
        /// bounded V2 task set. A pending round defers the entire aggregate
        /// worker entry because its task components must be scored together;
        /// terminal infrastructure failures can be removed as abstentions.
        fn v2_round_gate(
            epoch: u32,
            account: &T::AccountId,
        ) -> (bool, Vec<flchain_task_registry::TaskId>) {
            let mut terminal_failures = Vec::new();
            for task_id in EpochSketchTasks::<T>::get(epoch, account) {
                if T::RoundFinalized::is_finalized(task_id, epoch) {
                    continue;
                }
                if T::RoundFinalized::is_terminal_failure(task_id, epoch) {
                    terminal_failures.push(task_id);
                } else {
                    return (true, Vec::new());
                }
            }
            (false, terminal_failures)
        }

        /// Rebuild the aggregate contribution from only the worker's clean
        /// task components. `None` when every task failed or the task list
        /// overflowed and can no longer be partitioned.
        fn clean_task_contribution(
            epoch: u32,
            account: &T::AccountId,
            contribution: ContributionScore<T::AccountId>,
            failed_tasks: &[flchain_task_registry::TaskId],
        ) -> Option<ContributionScore<T::AccountId>> {
            if EpochWorkerTasksOverflow::<T>::get(epoch, account) {
                return None;
            }
            let mut clean = ContributionScore {
                account: contribution.account.clone(),
                total_samples: 0,
                total_steps: 0,
                commitment_count: 0,
                shard_coverage: 0,
                quality_score: 0,
                audit_passes: 0,
                audit_failures: 0,
                reliability_bps: 0,
                loss_delta_milli: 0,
                alignment_bps: 0,
            };
            let mut found = false;
            for task_id in EpochWorkerTasks::<T>::get(epoch, account) {
                if failed_tasks.contains(&task_id) {
                    continue;
                }
                let Some(part) = EpochTaskContributions::<T>::get((task_id, epoch, account)) else {
                    continue;
                };
                found = true;
                let prior_count = clean.commitment_count as u64;
                let part_count = part.commitment_count as u64;
                let total_quality = (clean.quality_score as u64)
                    .saturating_mul(prior_count)
                    .saturating_add((part.quality_score as u64).saturating_mul(part_count));
                clean.total_samples = clean.total_samples.saturating_add(part.total_samples);
                clean.total_steps = clean.total_steps.saturating_add(part.total_steps);
                clean.commitment_count =
                    clean.commitment_count.saturating_add(part.commitment_count);
                clean.shard_coverage = clean.shard_coverage.saturating_add(part.shard_coverage);
                clean.quality_score = total_quality
                    .checked_div(clean.commitment_count as u64)
                    .unwrap_or(0)
                    .min(10_000) as u32;
            }
            found.then_some(clean)
        }
    }
}

/// Implement `EpochObserver` for the rewards pallet.
/// On new epoch N, settle rewards for epoch N-1.
impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(_epoch: u32) {
        // Settlement is an explicit permissionless batch crank. The epoch
        // hook must not scan reward, commitment, or audit-result storage.
    }
}

/// Derive reward-side state directly from fl-pow's verified on-chain facts.
///
/// This is the sole write path into `EpochContributions` /
/// `EpochAuditFailures`: the runtime wires fl-pow's `CommitmentObserver` to
/// this pallet, replacing the former Root mirror extrinsics.
impl<T: pallet::Config> flchain_fl_pow::FlPowObserver<T::AccountId> for pallet::Pallet<T> {
    fn on_verified_commitment(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &T::AccountId,
        shard_index: u16,
        num_samples: u32,
        num_steps: u32,
        requires_sketch: bool,
    ) {
        if !<T as pallet::Config>::RewardsActive::get() {
            return;
        }
        // LOW-6 / spec 23: a commitment for an epoch that already finished
        // settling can never be paid (the pool for it is gone), so neither
        // record it nor draw task escrow for it — drawing would burn escrow
        // with no possible recipient.
        if pallet::TaskSettledEpochs::<T>::get(task_id, epoch) {
            return;
        }

        // Move real reserved task funding into the sovereign pot BEFORE
        // creating any contribution/reward liability. An exhausted task
        // budget therefore produces no unbacked contribution record.
        let pot = pallet::Pallet::<T>::reward_pot_account();
        let base_reward = <T as pallet::Config>::BaseRewardPerCommitment::get();
        let escrow: u128 =
            flchain_task_registry::TaskRewardEscrow::<T>::get(task_id).saturated_into();
        if base_reward == 0 || escrow < base_reward {
            return;
        }
        let drawn =
            flchain_task_registry::Pallet::<T>::draw_task_reward(
                task_id,
                &pot,
                <<T as pallet::Config>::BaseRewardPerCommitment as frame_support::traits::Get<
                    u128,
                >>::get(),
            );
        if drawn != base_reward {
            return;
        }

        // A newly seen task reopens the epoch-number drain flag so a later
        // permissionless settle can pay it.
        pallet::SettledEpochs::<T>::remove(epoch);
        if !pallet::EpochTouchedTasks::<T>::contains_key(epoch, task_id) {
            pallet::EpochTouchedTasks::<T>::insert(epoch, task_id, true);
            pallet::UnsettledRewardEpochsByTask::<T>::mutate(task_id, |count| {
                *count = count.saturating_add(1);
            });
        }
        // A late audit for a previously settled sibling task may have
        // written task-agnostic stats; drop them when this worker starts
        // a fresh contribution at the same training-epoch number.
        if !pallet::EpochContributions::<T>::contains_key(epoch, worker) {
            pallet::EpochAuditStats::<T>::remove(epoch, worker);
        }

        // fl-pow guarantees uniqueness per (worker, task, epoch, shard), so
        // each call may count one unit of shard coverage; duplicates cannot
        // inflate contributions.
        //
        // Spec 14: `num_samples` is self-reported by the worker, so it is
        // capped per commitment — inflating the field beyond the cap earns
        // nothing.
        let capped_samples =
            num_samples.min(
                <<T as pallet::Config>::MaxSamplesPerCommitment as frame_support::traits::Get<
                    u32,
                >>::get(),
            );
        let task_tracked = pallet::Pallet::<T>::record_contribution_internal(
            task_id,
            epoch,
            worker.clone(),
            capped_samples,
            num_steps,
            1,
            10_000,
        );
        if requires_sketch {
            if task_tracked {
                let shard_tracked = pallet::EpochSketchCommitmentShards::<T>::mutate(
                    (task_id, epoch, worker),
                    |shards| {
                        shards.contains(&shard_index) || shards.try_push(shard_index).is_ok()
                    },
                );
                if !shard_tracked {
                    // This should be unreachable because fl-pow applies the
                    // same commitment bound. Fail closed if the runtime is
                    // misconfigured instead of losing shard authorization.
                    pallet::EpochSketchTasksOverflow::<T>::insert(epoch, worker, true);
                }
                pallet::EpochSketchTasks::<T>::mutate(epoch, worker, |tasks| {
                    if !tasks.contains(&task_id) {
                        // On overflow (>16 distinct V2 tasks per worker-epoch)
                        // the extra task cannot be tracked, so its
                        // round-finalized gate is unverifiable.
                        if tasks.try_push(task_id).is_err() {
                            pallet::EpochSketchTasksOverflow::<T>::insert(epoch, worker, true);
                        }
                    }
                });
            } else {
                // The general worker-task index overflowed first. Preserve the
                // V2-specific observability bit without creating per-task
                // sketch state.
                pallet::EpochSketchTasksOverflow::<T>::insert(epoch, worker, true);
            }
        }

        pallet::EpochRewardPool::<T>::mutate(epoch, |pool| *pool = pool.saturating_add(drawn));
        pallet::BackedEpochRewardPool::<T>::mutate(epoch, |backed| {
            *backed = backed.saturating_add(drawn);
        });
        pallet::TotalEpochPoolLiability::<T>::mutate(|total| {
            *total = total.saturating_add(drawn);
        });
    }

    fn on_audit_resolved(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &T::AccountId,
        passed: bool,
    ) {
        // Invariant: feed the chain-maintained task-registry reliability
        // score, which nothing updated before (see note_worker_audit).
        flchain_task_registry::Pallet::<T>::note_worker_audit(worker, passed);
        // Spec 14: tally passes AND failures so settlement can fold an
        // audit pass-rate multiplier into the worker-local quality factor. Skip
        // unless this task has a live recorded contribution, so unfunded or
        // late verdicts cannot poison a sibling task at the same epoch.
        let task_settled = pallet::TaskSettledEpochs::<T>::get(task_id, epoch);
        let live_epoch = pallet::EpochContributions::<T>::contains_key(epoch, worker);
        if !task_settled
            && live_epoch
            && pallet::EpochTaskContributions::<T>::contains_key((task_id, epoch, worker))
        {
            pallet::EpochAuditStats::<T>::mutate(epoch, worker, |(passes, failures)| {
                if passed {
                    *passes = passes.saturating_add(1);
                } else {
                    *failures = failures.saturating_add(1);
                }
            });
        }
        if !passed {
            let tracked = pallet::EpochWorkerTasks::<T>::get(epoch, worker).contains(&task_id);
            let task_index_overflow = pallet::EpochWorkerTasksOverflow::<T>::get(epoch, worker);
            // A live contribution for this task consumes the per-task flag at
            // settlement; a late verdict after settlement is penalized here.
            if live_epoch && !task_settled && tracked {
                Self::note_audit_failed_task(epoch, worker, task_id);
                pallet::EpochAuditFailures::<T>::insert((task_id, epoch, worker), true);
            } else if live_epoch && !task_settled && task_index_overflow {
                // This task was the seventeenth-or-later distinct task, so no
                // unindexable live failure flag may be written. The worker-level
                // failure presence bit drives one fail-closed settlement slash;
                // the per-task marker preserves late-verdict idempotency.
                pallet::EpochAuditFailureOverflowPresent::<T>::insert(epoch, worker, true);
                pallet::EpochAuditOverflowedTasks::<T>::insert(
                    (epoch, worker.clone(), task_id),
                    true,
                );
            } else {
                // Idempotent per `(task, epoch, worker)` so a sibling task at
                // the same training epoch is not suppressed by this penalty.
                if !Self::audit_failure_already_penalized(task_id, epoch, worker) {
                    Self::mark_task_audit_slashed(task_id, epoch, worker);
                    Self::slash_account_for_reason(
                        worker.clone(),
                        SlashReason::AuditFailure,
                        epoch,
                    );
                    // A live sibling contribution at this training-epoch
                    // number belongs to another task; do not wipe it.
                    if !pallet::EpochContributions::<T>::contains_key(epoch, worker) {
                        Self::remove_epoch_worker_state(epoch, worker);
                    }
                } else if !pallet::EpochAuditFailureSlashed::<T>::get((
                    task_id,
                    epoch,
                    worker.clone(),
                )) {
                    Self::mark_task_audit_slashed(task_id, epoch, worker);
                }
            }
        }
    }

    fn on_audit_reveal_missed(epoch: u32, worker: &T::AccountId) -> bool {
        Self::slash_account_for_reason(worker.clone(), SlashReason::MissingAuditReveal, epoch);
        true
    }

    fn on_audit_inconclusive(
        task_id: flchain_task_registry::TaskId,
        epoch: u32,
        worker: &T::AccountId,
    ) {
        // A late abstention for an already-drained task must not poison a
        // sibling task that reuses the same training-epoch number.
        if pallet::TaskSettledEpochs::<T>::get(task_id, epoch) {
            return;
        }

        let tracked = pallet::EpochWorkerTasks::<T>::get(epoch, worker).contains(&task_id);
        if !tracked {
            if !pallet::EpochWorkerTasksOverflow::<T>::get(epoch, worker)
                || pallet::EpochAuditInconclusivePresent::<T>::get(epoch, worker)
            {
                return;
            }
            // An overflowed task has no per-task reward state. The O(1)
            // presence bit is sufficient to discard the whole worker epoch and
            // does not leave an unindexable marker behind.
            pallet::EpochAuditInconclusivePresent::<T>::insert(epoch, worker, true);
            pallet::Pallet::<T>::deposit_event(pallet::Event::AuditContributionWithheld {
                task_id,
                epoch,
                account: worker.clone(),
            });
            return;
        }

        if pallet::EpochAuditInconclusive::<T>::get((task_id, epoch, worker)) {
            return;
        }

        pallet::EpochAuditInconclusive::<T>::insert((task_id, epoch, worker), true);
        pallet::EpochAuditInconclusivePresent::<T>::insert(epoch, worker, true);
        pallet::Pallet::<T>::deposit_event(pallet::Event::AuditContributionWithheld {
            task_id,
            epoch,
            account: worker.clone(),
        });
    }
}
