#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;

mod scheduler;

#[cfg(test)]
mod tests;

mod types;
pub mod weights;
pub use weights::WeightInfo;

use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::BoundedVec;
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

pub use pallet::*;
pub use scheduler::{assign_shards, worker_score};
pub use types::{
    DatasetCommitmentData, MAX_V2_OPENED_COORDS, MAX_V2_SKETCH_DIM, MIN_V2_SKETCH_DIM, ModelHash,
    ModelSpec, ModelSpecData, PrivacyTier, ShardAssignment, ShardAssignmentData, SketchConfig,
    SupersededDatasetCommitment, TaskCompletionData, TaskId, TaskProfile, TaskStatus, TrainingTask,
    TrainingTaskData, VerificationProfile, WorkerCapability, WorkerCapabilityData, is_prime_u64,
};

pub type ModelNameOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxModelNameLen>;
pub type CrtPrimesOf<T> = BoundedVec<u64, <T as pallet::Config>::MaxCrtPrimes>;
pub type TrainingTaskOf<T> = TrainingTaskData<ModelNameOf<T>, CrtPrimesOf<T>>;
pub type WorkerCapabilityOf<T> = WorkerCapabilityData<<T as frame_system::Config>::AccountId>;
pub type ShardAssignmentOf<T> = ShardAssignmentData<<T as frame_system::Config>::AccountId>;
pub type DatasetCommitmentOf<T> =
    DatasetCommitmentData<frame_system::pallet_prelude::BlockNumberFor<T>>;
pub type TaskCompletionOf<T> = TaskCompletionData<frame_system::pallet_prelude::BlockNumberFor<T>>;

/// Named-reserve identifier for the worker registration bond. The rewards pallet
/// slashes this same named reserve, so a caught worker actually loses stake.
pub const WORKER_RESERVE_ID: [u8; 8] = *b"flworker";

/// Named-reserve identifier for the aggregator bond (Phase A of
/// docs/AGGREGATOR_DECENTRALIZATION.md). Aggregation-round proposals (now in
/// the flchain-aggregation pallet) may only be driven by accounts holding
/// this bond, which future phases slash on proven misbehaviour (wrong
/// aggregate, censorship, withholding). Bond custody stays here because the
/// rewards pallet also gates on [`AggregatorBonds`].
pub const AGGREGATOR_RESERVE_ID: [u8; 8] = *b"flaggreg";
/// Named reserve for the AUDIT VERIFIER bond (P1 of docs/FLPOW_SECURITY.md).
/// Separate from the aggregator and worker reserves so a verifier's stake is
/// slashable for its verification duty alone.
pub const VERIFIER_RESERVE_ID: [u8; 8] = *b"flverify";

/// Maximum length (bytes) of a bonded aggregator's advertised endpoint
/// (plain URL string for now; libp2p rendezvous is future work — see
/// docs/AGGREGATOR_DECENTRALIZATION.md §3.3 / §5.3).
pub const MAX_AGGREGATOR_ENDPOINT_LEN: u32 = 128;

/// Named-reserve identifier for the task creator's reward escrow. The rewards
/// pallet draws each per-commitment reward from this reserve and resolves the
/// resulting imbalance into its sovereign pot, so protocol rewards remain
/// backed by task funding instead of becoming an unbacked internal IOU.
pub const TASK_RESERVE_ID: [u8; 8] = *b"fltaskrw";

/// Named-reserve identifier for per-commitment audit collateral. Each admitted
/// commitment earmarks its own amount, so a penalty on one commitment can never
/// consume the deterrent that backs another one.
pub const COMMITMENT_COLLATERAL_ID: [u8; 8] = *b"flcollat";

/// Balance type of the pallet's staking currency.
pub type BalanceOf<T> = <<T as pallet::Config>::Currency as frame_support::traits::Currency<
    <T as frame_system::Config>::AccountId,
>>::Balance;

/// Runtime-owned view over the other FL pallets' drain state. Keeping this
/// trait in task-registry avoids a crate cycle while still making task escrow
/// refunds conditional on aggregation/audit/reward work actually finishing.
pub trait TaskCompletionGuard {
    fn is_drained(task_id: TaskId, drain_epoch: u32) -> bool;
}

impl TaskCompletionGuard for () {
    fn is_drained(_task_id: TaskId, _drain_epoch: u32) -> bool {
        true
    }
}

/// Runtime-owned view over a worker's outstanding slashable liabilities
/// (unresolved audits and unsettled reward epochs) in other FL pallets. A
/// worker bond stays reserved while either can still produce a slash, so an
/// audit that outlives `UnbondingDelay` cannot be escaped by unbonding.
pub trait WorkerUnbondGuard<AccountId> {
    fn has_outstanding_liability(worker: &AccountId) -> bool;
}

impl<AccountId> WorkerUnbondGuard<AccountId> for () {
    fn has_outstanding_liability(_worker: &AccountId) -> bool {
        false
    }
}

/// Runtime-owned verifier liability gate. Counts live and provisional votes,
/// including challenge obligations, until terminal audit settlement.
pub trait VerifierUnbondGuard<AccountId> {
    fn has_outstanding_liability(verifier: &AccountId) -> bool;
}

impl<AccountId> VerifierUnbondGuard<AccountId> for () {
    fn has_outstanding_liability(_verifier: &AccountId) -> bool {
        false
    }
}

/// ADR 0050: most runtime fingerprints one worker or verifier may declare.
/// One fingerprint covers one (model, batch, clip, scale, platform) replay
/// configuration, so a machine serving a few configurations needs a few.
pub const MAX_RUNTIME_FINGERPRINTS: u32 = 8;

/// ADR 0050: the runtime fingerprints an account declares it can reproduce.
pub type RuntimeFingerprints =
    BoundedVec<[u8; 32], frame_support::traits::ConstU32<MAX_RUNTIME_FINGERPRINTS>>;

/// ADR 0050: which workers a task may be scheduled on.
#[derive(Clone, Copy, Eq, PartialEq, RuntimeDebug)]
pub enum TaskRuntimeRequirement {
    /// The chain has no audit policy for the task: no hardware filter.
    Unrestricted,
    /// Only workers that declared this runtime fingerprint.
    Fingerprint([u8; 32]),
    /// A policy id resolves but its policy cannot be read. The task stays
    /// Pending rather than being scheduled on unknown hardware.
    Unresolvable,
}

/// Runtime-owned bridge to the audit policy a task's audits replay under.
/// The policy lives in fl-pow, which depends on this pallet, so the runtime
/// wires fl-pow's implementation in here.
pub trait TaskRuntimeFingerprint {
    /// Resolve the task's audit-policy fingerprint for scheduling, and pin
    /// the resolved policy id to the task when it has none yet, so that
    /// assignment and later audits cannot resolve different policies.
    fn pin_task_runtime_fingerprint(task_id: TaskId) -> TaskRuntimeRequirement;
}

impl TaskRuntimeFingerprint for () {
    fn pin_task_runtime_fingerprint(_task_id: TaskId) -> TaskRuntimeRequirement {
        TaskRuntimeRequirement::Unrestricted
    }
}

/// Runtime-owned lifecycle hook for pallets that must snapshot bounded drain
/// state when completion starts and reclaim that snapshot after completion.
/// The request hook is fallible and runs transactionally with the request, so
/// a task never enters closing state without a complete aggregation snapshot.
pub trait TaskCompletionObserver {
    fn on_requested(task_id: TaskId, drain_epoch: u32) -> frame_support::dispatch::DispatchResult;
    fn on_completed(task_id: TaskId, drain_epoch: u32);
}

impl TaskCompletionObserver for () {
    fn on_requested(
        _task_id: TaskId,
        _drain_epoch: u32,
    ) -> frame_support::dispatch::DispatchResult {
        Ok(())
    }

    fn on_completed(_task_id: TaskId, _drain_epoch: u32) {}
}

#[derive(Clone, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo, RuntimeDebug)]
pub struct CreateTaskParams<Name, Primes> {
    pub epoch: u32,
    pub model_name: Name,
    pub parameter_count: u64,
    pub num_shards: u16,
    pub model_hash: ModelHash,
    pub min_train_steps: u32,
    pub crt_primes: Primes,
    pub verification_profile: VerificationProfile,
    pub sketch_config: Option<SketchConfig>,
    /// M6 (spec 15): data-plane profile — trailing SCALE append; pre-spec-15
    /// encoders append `0x00` (`HorizontalAdapterFL`).
    pub task_profile: types::TaskProfile,
    /// S8: the creator's declared compute cost of ONE honest round, in the
    /// same units as the bond (docs/FLPOW_SECURITY.md S8).
    ///
    /// This is what makes the economic safety condition checkable:
    /// `P_audit · f_slash · MinWorkerBond > λ · C_round`. A task whose
    /// declared cost the configured bond cannot deter is REJECTED at
    /// creation, because accepting it would mean running a task where
    /// cheating is positive-EV by construction.
    ///
    /// `0` opts out and is permitted only when `AllowUnpricedTasks` is set —
    /// a dev/testnet escape hatch that production genesis must close.
    /// Trailing SCALE append.
    pub expected_round_cost: u128,
    /// S7: the privacy tier this task runs under. Only
    /// [`PrivacyTier::SpotCheck`] (T1) is accepted — T2/T3 are declared in
    /// the type so the roadmap is legible, but a task created under them
    /// would carry a privacy promise the chain cannot enforce (no
    /// attestation verifier, no ZK step verifier). Trailing SCALE append.
    pub privacy_tier: PrivacyTier,
}

#[frame_support::pallet]
pub mod pallet {
    use crate::weights::WeightInfo as _;
    use frame_support::storage::StoragePrefixedMap;
    use frame_support::traits::ConstU32;
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_std::vec::Vec;

    use super::BalanceOf;
    use super::{
        AGGREGATOR_RESERVE_ID, CreateTaskParams, CrtPrimesOf, ModelNameOf, ModelSpecData,
        ShardAssignmentOf, SketchConfig, TASK_RESERVE_ID, TaskEpochObserver, TaskId, TaskStatus,
        TrainingTaskOf, VERIFIER_RESERVE_ID, VerificationProfile, WORKER_RESERVE_ID,
        WorkerCapabilityOf, assign_shards,
    };
    use sp_runtime::traits::{SaturatedConversion, Saturating, Zero};

    const EPOCH_OBSERVER_TASK_LIMIT: u32 = 1;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type RewardsActive: Get<bool>;
        #[pallet::constant]
        type MaxModelNameLen: Get<u32>;

        #[pallet::constant]
        type MaxCrtPrimes: Get<u32>;

        #[pallet::constant]
        type MaxAssignmentsPerTask: Get<u32>;

        /// Independent population bound. All eligible accounts participate in matching.
        #[pallet::constant]
        type MaxActiveWorkers: Get<u32>;

        /// Backlog capacity is independent of both placements and page size.
        #[pallet::constant]
        type MaxPendingTasksPerEpoch: Get<u32>;

        /// Maximum number of complete matching attempts per permissionless call.
        #[pallet::constant]
        type MaxTasksPerAssignmentCall: Get<u32>;

        #[pallet::constant]
        type MaxTrainSteps: Get<u32>;

        /// Number of distinct worker identities assigned to every model
        /// shard. The runtime requires five, including for threshold tasks.
        #[pallet::constant]
        type MinWorkersPerShard: Get<u32>;

        /// Hard cap on concurrently active (non-completed) tasks. Bounds the
        /// per-task index storage (`Tasks`, `TaskAssignments`,
        /// `TaskCreators`, `TaskRewardEscrow`) so a funded chain cannot
        /// accumulate unbounded task records (HIGH-2).
        #[pallet::constant]
        type MaxActiveTasks: Get<u32>;

        /// Supplies the current DPoS/session epoch so the storage migration
        /// can seed `CurrentEpoch` on a mid-epoch upgrade.
        type EpochProvider: frame_support::traits::Get<u32>;

        /// Observes a task training-epoch advance (finished_epoch -> new epoch).
        type TaskEpochObserver: TaskEpochObserver;

        /// Cross-pallet proof that an announced task shutdown has no live
        /// aggregation, audit-selection/audit, or pre-settlement reward work.
        type TaskCompletionGuard: super::TaskCompletionGuard;

        /// Blocks worker bond release while an audit or reward settlement
        /// that can still slash the bond is outstanding.
        type WorkerUnbondGuard: super::WorkerUnbondGuard<Self::AccountId>;
        type VerifierUnbondGuard: super::VerifierUnbondGuard<Self::AccountId>;

        /// Snapshots and later removes cross-pallet completion-drain state.
        type TaskCompletionObserver: super::TaskCompletionObserver;

        /// Initial scheduler reliability assigned to newly registered workers.
        ///
        /// Workers may report hardware capacity, but reliability must come from
        /// chain-maintained reputation rather than an untrusted signup claim.
        #[pallet::constant]
        type InitialWorkerReliabilityBps: Get<u16>;

        /// Permit V1 norm-only tasks.
        ///
        /// Production runtimes should set this to `false`; local/demo tests can
        /// enable it for backwards-compatible V1 norm-only flows.
        #[pallet::constant]
        type AllowV1Tasks: Get<bool>;

        /// Extrinsic weight calculator. Conservative hand-tuned bounds today;
        /// benchmark-generated weights replace this implementation later.
        type WeightInfo: crate::weights::WeightInfo;

        /// Staking currency for the worker registration bond. Must support named
        /// reserves so the rewards pallet can slash the bond specifically.
        type Currency: frame_support::traits::NamedReservableCurrency<
                Self::AccountId,
                ReserveIdentifier = [u8; 8],
            >;

        /// Bond a worker must reserve at registration. Reserved under
        /// [`WORKER_RESERVE_ID`] and slashable on audit failure / misbehaviour,
        /// so cheating is negative-EV even for a worker with no reward balance.
        #[pallet::constant]
        type MinWorkerBond: Get<super::BalanceOf<Self>>;

        /// Bond an aggregator must reserve before it may lead aggregation
        /// rounds (flchain-aggregation pallet) or report sketch statuses
        /// (rewards pallet). Reserved under [`AGGREGATOR_RESERVE_ID`];
        /// future phases slash it on proven wrong aggregates / censorship
        /// (Phase C of docs/AGGREGATOR_DECENTRALIZATION.md).
        #[pallet::constant]
        type MinAggregatorBond: Get<super::BalanceOf<Self>>;

        /// S8: safety margin λ, ×100 (`300` = 3.0). The deterrent must
        /// EXCEED the round cost by this factor, not merely match it.
        #[pallet::constant]
        type EconomicSafetyMarginX100: Get<u32>;

        /// S8: the live audit selection probability in basis points. MUST
        /// match `FlPow::AuditProbability`; drift makes the safety check
        /// meaningless while still looking enforced.
        #[pallet::constant]
        type AuditProbabilityBps: Get<u16>;

        /// S8: the `AuditFailure` slash fraction in basis points. MUST match
        /// `SlashReason::AuditFailure::base_bps()` in the rewards pallet.
        #[pallet::constant]
        type AuditFailureSlashBps: Get<u16>;

        /// Maximum funded payout per commitment; wired to rewards in runtime.
        #[pallet::constant]
        type MaxRewardPerCommitment: Get<u128>;

        /// S8: permit tasks that declare no round cost. Dev/testnet only —
        /// production genesis must set this false, and
        /// `scripts/check_prod_spec.py` asserts it, because an unpriced task
        /// is one the bond cannot be shown to deter.
        #[pallet::constant]
        type AllowUnpricedTasks: Get<bool>;

        /// Default unbonding delay (blocks) between deregistration/unbond
        /// and the bond becoming claimable. Genesis-overridable via
        /// [`UnbondingDelay`]. MUST exceed the probabilistic-audit
        /// resolution horizon on production chains — otherwise a cheating
        /// worker exits with its full bond before the audit that would
        /// slash it lands. Zero (dev default) preserves the legacy
        /// instant-unreserve behaviour.
        #[pallet::constant]
        type DefaultUnbondingDelayBlocks: Get<BlockNumberFor<Self>>;

        /// Minimum on-chain cooldown between announcing completion and the
        /// first permissionless finalize attempt. This is independent of bond
        /// unbonding policy; actual cross-pallet drain state is checked too.
        #[pallet::constant]
        type TaskCompletionCooldownBlocks: Get<BlockNumberFor<Self>>;

        /// Maximum length of a checkpoint content id. Consumed by the
        /// flchain-aggregation pallet (its `Config` supertraits this one)
        /// for the aggregate-proposal / canonical-checkpoint CID bound.
        #[pallet::constant]
        type MaxCheckpointCidLen: Get<u32>;

        /// Minimum reward budget a task creator must escrow at task creation.
        /// Reserved under [`TASK_RESERVE_ID`]; the rewards pallet draws worker
        /// rewards from this escrow, so tasks fund the rewards they emit.
        #[pallet::constant]
        type MinTaskRewardBudget: Get<super::BalanceOf<Self>>;

        /// Maximum number of bonded aggregators in the ordered leader-election
        /// registry.
        #[pallet::constant]
        type MaxAggregators: Get<u32>;

        /// Minimum bond an audit verifier must reserve under
        /// [`VERIFIER_RESERVE_ID`] (P1 of docs/FLPOW_SECURITY.md).
        #[pallet::constant]
        type MinVerifierBond: Get<super::BalanceOf<Self>>;

        /// Maximum number of bonded verifiers in the sampling pool.
        #[pallet::constant]
        type MaxVerifiers: Get<u32>;

        /// DEPRECATED (M2): leader-timeout rotation moved to the
        /// flchain-aggregation pallet (`crank_round` bumps the round attempt,
        /// which rotates the leader). Kept only so downstream `Config`
        /// implementations (rewards mock, runtime) stay source-compatible;
        /// remove at the next task-registry Config break.
        #[pallet::constant]
        type RoundLeaderTimeoutBlocks: Get<u32>;

        /// ADR 0050: resolves (and pins) the runtime fingerprint a task's
        /// audits replay under, so assignment only picks matching workers.
        type TaskRuntimeFingerprint: super::TaskRuntimeFingerprint;
    }

    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);

    /// HIGH-2 (Codex P2): `ActiveTaskCount` is a new `ValueQuery` counter. On
    /// upgrade it must be seeded from existing non-completed tasks or the
    /// creation gate would permit `MaxActiveTasks` extra tasks on a live chain.
    pub(crate) const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);

    /// Tasks visited per block while seeding `ActiveTaskCount`. Tests use a
    /// tighter bound so the cursor path is exercised (Codex P1).
    #[cfg(not(test))]
    const ACTIVE_TASK_MIGRATE_LIMIT: u32 = 64;
    #[cfg(test)]
    const ACTIVE_TASK_MIGRATE_LIMIT: u32 = 2;

    /// Persistent audit reliability, independent of active registration.
    /// Existing capabilities supply the initial value on a drained upgrade.
    #[pallet::storage]
    pub type WorkerReliability<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u16, OptionQuery>;

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_runtime_upgrade() -> Weight {
            let mut weight = Self::migrate_active_task_count_batch();
            // Spec 56 (ADR 0093): build the verifier fingerprint index once.
            // Bounded by `MaxVerifiers` verifiers and
            // `MAX_RUNTIME_FINGERPRINTS` fingerprints each.
            weight = weight.saturating_add(T::DbWeight::get().reads(1));
            if !VerifierFingerprintIndexBuilt::<T>::get() {
                weight = weight.saturating_add(Self::rebuild_verifier_fingerprint_index());
            }
            weight
        }

        fn on_initialize(_n: BlockNumberFor<T>) -> Weight {
            Self::migrate_active_task_count_batch()
        }
    }

    #[pallet::storage]
    #[pallet::getter(fn next_task_id)]
    pub type NextTaskId<T: Config> = StorageValue<_, TaskId, ValueQuery>;

    /// Number of tasks currently in a non-terminal state (Pending/Assigned).
    /// Incremented at creation, decremented on completion and capped by
    /// [`Config::MaxActiveTasks`] so the per-task index storage cannot grow
    /// without bound (HIGH-2).
    #[pallet::storage]
    #[pallet::getter(fn active_task_count)]
    pub type ActiveTaskCount<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// Latest epoch observed by [`flchain_dpos::EpochObserver::on_new_epoch`].
    /// Gates permissionless `auto_assign_epoch_tasks` to the current/past
    /// window so an arbitrary signed account cannot schedule a future epoch
    /// (LOW-11).
    #[pallet::storage]
    #[pallet::getter(fn current_epoch)]
    pub type CurrentEpoch<T: Config> = StorageValue<_, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn tasks)]
    pub type Tasks<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, TrainingTaskOf<T>>;

    /// Raw storage key of the last `Tasks` entry visited by the v0→v1
    /// `ActiveTaskCount` rewrite. Absent once [`STORAGE_VERSION`] is current.
    #[pallet::storage]
    pub(crate) type ActiveTaskMigrateCursor<T: Config> =
        StorageValue<_, BoundedVec<u8, ConstU32<512>>, OptionQuery>;

    /// Running non-completed tally for the in-flight `ActiveTaskCount`
    /// rewrite. Written to [`ActiveTaskCount`] only when the walk finishes.
    #[pallet::storage]
    pub(crate) type ActiveTaskMigrateCount<T: Config> = StorageValue<_, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn worker_capabilities)]
    pub type WorkerCapabilities<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, WorkerCapabilityOf<T>>;

    /// Bounded active worker index used by epoch hooks and root batch assignment.
    #[pallet::storage]
    #[pallet::getter(fn active_workers)]
    pub type ActiveWorkers<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxActiveWorkers>, ValueQuery>;

    /// Bounded queue by target epoch. Only one page is matched per crank.
    #[pallet::storage]
    #[pallet::getter(fn pending_tasks_by_epoch)]
    pub type PendingTasksByEpoch<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u32,
        BoundedVec<TaskId, T::MaxPendingTasksPerEpoch>,
        ValueQuery,
    >;

    #[pallet::storage]
    #[pallet::getter(fn task_assignments)]
    pub type TaskAssignments<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        TaskId,
        BoundedVec<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>,
        ValueQuery,
    >;

    /// Aggregators that have reserved the [`AGGREGATOR_RESERVE_ID`] bond and
    /// may therefore post round records. Value is the reserved amount.
    #[pallet::storage]
    #[pallet::getter(fn aggregator_bonds)]
    pub type AggregatorBonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::BalanceOf<T>>;

    /// Ordered registry of bonded aggregators used for deterministic per-round
    /// leader selection (M4: aggregator election & rotation).
    #[pallet::storage]
    #[pallet::getter(fn aggregator_list)]
    pub type AggregatorList<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxAggregators>, ValueQuery>;

    /// Advertised gRPC endpoint per bonded aggregator (M4 endpoint
    /// discovery): workers resolve the round leader's endpoint from here
    /// instead of a static `AGGREGATOR_URL`. Plain bounded byte string
    /// (e.g. `host:port`); set at `bond_aggregator` or via
    /// `set_aggregator_endpoint`.
    #[pallet::storage]
    #[pallet::getter(fn aggregator_endpoints)]
    pub type AggregatorEndpoints<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<u8, ConstU32<{ super::MAX_AGGREGATOR_ENDPOINT_LEN }>>,
    >;

    #[pallet::type_value]
    pub fn DefaultUnbondingDelay<T: Config>() -> BlockNumberFor<T> {
        T::DefaultUnbondingDelayBlocks::get()
    }

    /// Unbonding delay in blocks (A2 of docs/PRODUCTION_READINESS.md).
    /// Genesis-configurable so one runtime serves both a permissive devnet
    /// (0 = instant unreserve, the pre-spec-20 behaviour) and a strict
    /// production chain (days-scale delay covering the audit horizon) —
    /// the same pattern as aggregation's `AllowUnattested`.
    #[pallet::storage]
    #[pallet::getter(fn unbonding_delay_blocks)]
    pub type UnbondingDelay<T: Config> =
        StorageValue<_, BlockNumberFor<T>, ValueQuery, DefaultUnbondingDelay<T>>;

    #[pallet::type_value]
    pub fn DefaultAllowUnpriced<T: Config>() -> bool {
        T::AllowUnpricedTasks::get()
    }

    /// S8: whether tasks may declare no round cost (`expected_round_cost =
    /// 0`). Genesis-configurable (dev/local chains set `true`) so one runtime
    /// serves both a permissive devnet and a strict production chain — the
    /// same pattern as aggregation's `AllowUnattested` and fl-pow's
    /// `AllowDemoParams`. `ensure_economically_deterred` reads THIS value
    /// rather than the `Config` constant directly.
    #[pallet::storage]
    #[pallet::getter(fn allow_unpriced)]
    pub type AllowUnpriced<T: Config> = StorageValue<_, bool, ValueQuery, DefaultAllowUnpriced<T>>;

    /// Verifiers that have reserved the [`VERIFIER_RESERVE_ID`] bond and may
    /// therefore be drawn onto an audit committee (P1 of
    /// docs/FLPOW_SECURITY.md). Value is the reserved amount.
    ///
    /// A verifier is deliberately NOT required to be a block producer: the
    /// whole point of the registry is that the committee deciding audits is
    /// not the same set that produces blocks.
    #[pallet::storage]
    #[pallet::getter(fn verifier_bonds)]
    pub type VerifierBonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::BalanceOf<T>>;

    /// Ordered registry of bonded verifiers, used for deterministic VRF
    /// sampling of a per-audit committee.
    #[pallet::storage]
    #[pallet::getter(fn verifier_list)]
    pub type VerifierList<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxVerifiers>, ValueQuery>;

    /// ADR 0050: runtime fingerprints each worker declared it can train
    /// under. `assign_task` only schedules a task on workers whose set holds
    /// the task policy's fingerprint. A separate map (not a field of
    /// `WorkerCapabilities`) so existing records need no migration. Cleared
    /// when the worker deactivates or deregisters; daemons re-declare on
    /// start.
    #[pallet::storage]
    #[pallet::getter(fn worker_runtime_fingerprints)]
    pub type WorkerRuntimeFingerprints<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::RuntimeFingerprints, ValueQuery>;

    /// ADR 0050: runtime fingerprints each bonded verifier declared it can
    /// replay under. fl-pow draws audit and challenge committees only from
    /// verifiers whose set holds the audit's snapshotted policy fingerprint.
    /// Cleared when the verifier starts unbonding.
    #[pallet::storage]
    #[pallet::getter(fn verifier_runtime_fingerprints)]
    pub type VerifierRuntimeFingerprints<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::RuntimeFingerprints, ValueQuery>;

    /// Verifiers waiting out the unbonding delay. Unlike the worker and
    /// aggregator paths, `unbond_verifier` ALWAYS parks here — even when the
    /// configured delay is zero — because `VerifierBonds` is what
    /// `slash_verifier_bond` needs to still be present at draw time. With the
    /// default zero `UnbondingDelay` a "release immediately" branch
    /// would make skipping a reveal completely free.
    #[pallet::storage]
    #[pallet::getter(fn pending_verifier_unbond)]
    pub type PendingVerifierUnbonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>>;

    /// Spec 56 (ADR 0093): for each runtime fingerprint, the verifiers that
    /// could replay an audit pinned to it, in [`VerifierList`] order. Exactly
    /// `VerifierList` filtered by [`Pallet::verifier_declares_fingerprint`],
    /// kept current by every call that changes one of its inputs (bond,
    /// unbond request, unbond claim, slash, fingerprint declaration). fl-pow
    /// draws base and challenge committees from this entry instead of
    /// reading four items for every verifier in the pool.
    ///
    /// Keys are chosen by verifiers, so they are hashed with
    /// `Blake2_128Concat`.
    #[pallet::storage]
    #[pallet::getter(fn verifiers_by_fingerprint)]
    pub type VerifiersByFingerprint<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], BoundedVec<T::AccountId, T::MaxVerifiers>>;

    /// Spec 56 (ADR 0093): whether [`VerifiersByFingerprint`] has been built
    /// from the registry. Genesis starts with an empty, consistent index; a
    /// live chain builds it in `on_runtime_upgrade`.
    #[pallet::storage]
    pub type VerifierFingerprintIndexBuilt<T: Config> = StorageValue<_, bool, ValueQuery>;

    /// Block at which each evicted aggregator was removed from the
    /// leader-election registry (spec 23).
    ///
    /// Eviction accompanies a 30%-tier slash, but it only removed the
    /// account from `AggregatorList` — `unbond_aggregator` followed by
    /// `bond_aggregator` (the re-bond path cancels a pending unbond) put it
    /// straight back into leader election, topped up to the minimum bond.
    /// Re-listing now waits out `UnbondingDelay` from the eviction, the same
    /// window that keeps a cheater's bond slashable.
    #[pallet::storage]
    #[pallet::getter(fn aggregator_evicted_at)]
    pub type EvictedAggregators<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>>;

    /// Deregistered workers waiting out the unbonding delay: account ->
    /// first block at which `claim_unbonded_worker` may release the
    /// remaining `WORKER_RESERVE_ID` reserve. The reserve stays slashable
    /// for the whole window.
    #[pallet::storage]
    #[pallet::getter(fn pending_worker_unbonds)]
    pub type PendingWorkerUnbonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    /// Unbonding aggregators: account -> first block at which
    /// `claim_unbonded_aggregator` may release the remaining
    /// `AGGREGATOR_RESERVE_ID` reserve. The `AggregatorBonds` record stays
    /// until the claim so aggregation-pallet slashes still land.
    #[pallet::storage]
    #[pallet::getter(fn pending_aggregator_unbonds)]
    pub type PendingAggregatorUnbonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, BlockNumberFor<T>, OptionQuery>;

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        /// Unbonding delay in blocks. Dev/local chain specs may set 0
        /// (instant unreserve); production genesis MUST set a delay
        /// exceeding the audit horizon (validated by
        /// `scripts/check_prod_spec.py`).
        pub unbonding_delay_blocks: BlockNumberFor<T>,
        /// S8: whether unpriced tasks are permitted. Defaults to the
        /// `Config::AllowUnpricedTasks` constant; dev/local specs set `true`,
        /// production specs MUST leave it false (enforced by
        /// `scripts/check_prod_spec.py`).
        pub allow_unpriced_tasks: bool,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                unbonding_delay_blocks: T::DefaultUnbondingDelayBlocks::get(),
                allow_unpriced_tasks: T::AllowUnpricedTasks::get(),
                _config: Default::default(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            UnbondingDelay::<T>::put(self.unbonding_delay_blocks);
            AllowUnpriced::<T>::put(self.allow_unpriced_tasks);
            // The registry is empty at genesis, so the empty index is exact.
            VerifierFingerprintIndexBuilt::<T>::put(true);
        }
    }

    /// S2 dataset pre-commitments: `(task, worker) -> DatasetCommitment`.
    ///
    /// This is the registry check 0 of docs/FLPOW_SECURITY.md S1 reads from.
    /// The auditor MUST resolve `data_root` here — never from the worker's
    /// reveal payload — and recompute `training_commitment` against it.
    /// `training_commitment` is an opaque hash, so the pallet itself cannot
    /// check which `data_root` was folded into it; this convention is what
    /// makes the S1↔S2 link real rather than an existence check.
    #[pallet::storage]
    #[pallet::getter(fn worker_dataset_commitment)]
    pub type WorkerDatasetCommitments<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        T::AccountId,
        super::DatasetCommitmentOf<T>,
    >;

    /// Account that created (and funded) each task. Task-lifecycle calls
    /// (`assign_task`, `complete_task`) accept this account or Root.
    #[pallet::storage]
    #[pallet::getter(fn task_creators)]
    pub type TaskCreators<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, T::AccountId>;

    /// Remaining reward escrow per task, backed 1:1 by the creator's
    /// [`TASK_RESERVE_ID`] named reserve. Drawn down into the reward sovereign
    /// pot as verified commitments accrue. Any undrawn remainder is returned to
    /// the creator when the task completes.
    #[pallet::storage]
    #[pallet::getter(fn task_reward_escrow)]
    pub type TaskRewardEscrow<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, super::BalanceOf<T>, ValueQuery>;

    /// Aggregate of every live [`TaskRewardEscrow`] owned by one creator.
    ///
    /// All tasks use the same named-reserve identifier, so the currency API
    /// exposes only a creator-level reserve balance. This O(1) companion lets
    /// draw/completion paths prove that one corrupt task ledger cannot consume
    /// reserve backing that belongs to a sibling task.
    #[pallet::storage]
    #[pallet::getter(fn creator_reward_escrow_total)]
    pub type CreatorRewardEscrowTotal<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::BalanceOf<T>, ValueQuery>;

    /// Two-phase completion request for an assigned task. New commitments stop
    /// when this record is created; the later completion boundary combines a
    /// fixed cooldown with a runtime proof that all previously admitted work
    /// has finished its aggregation, audit, and reward lifecycle.
    #[pallet::storage]
    #[pallet::getter(fn task_completion_request)]
    pub type TaskCompletionRequests<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, super::TaskCompletionOf<T>, OptionQuery>;

    // NOTE(M2): `RoundLeaderRotation` and `RoundRecords` migrated to the
    // flchain-aggregation pallet (testnet reset; no storage migration).
    // Round anchoring is now the aggregation round state machine
    // (`Rounds` / `RoundOutcomes` / `CanonicalCheckpoint`).

    /// Block at which the task's CURRENT training epoch started.
    ///
    /// Spec 46 re-introduces a map of this name (the pre-M2 one keyed round
    /// anchoring and was deleted with it — this is a fresh prefix on a reset
    /// chain, no migration). It is stamped when the task flips to
    /// `Assigned` and again on every successful
    /// [`Pallet::advance_task_epoch_unchecked`], so fl-pow's permissionless
    /// `skip_empty_task_epoch` can enforce the
    /// `EmptyEpochGraceBlocks` submission window before advancing a
    /// provably-empty epoch. Absent on a task assigned before spec 46 —
    /// an unknown epoch age is never proof of staleness, so the skip
    /// fails closed for such tasks until they advance once (or the chain
    /// is reset, matching the pre-existing deployment posture). Removed
    /// when the task completes.
    #[pallet::storage]
    #[pallet::getter(fn task_epoch_started_at)]
    pub type TaskEpochStartedAt<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, BlockNumberFor<T>, OptionQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        WorkerRegistered {
            account: T::AccountId,
            reliability_bps: u16,
        },
        WorkerActivityUpdated {
            account: T::AccountId,
            active: bool,
        },
        WorkerDeregistered {
            account: T::AccountId,
        },
        TaskCreated {
            task_id: TaskId,
            num_shards: u16,
            creator: T::AccountId,
            reward_budget: super::BalanceOf<T>,
        },
        TaskEpochAdvanced {
            task_id: TaskId,
            epoch: u32,
        },
        TaskAssigned {
            task_id: TaskId,
            num_assignments: u32,
        },
        /// LOW-10: auto-assignment could not record a task's assignment set
        /// (BoundedVec conversion overflow). The task was dropped from the
        /// epoch index so it is not retried forever.
        TaskAssignmentFailed {
            task_id: TaskId,
        },
        TaskCompleted {
            task_id: TaskId,
        },
        EpochTasksAutoAssigned {
            epoch: u32,
            tasks_assigned: u32,
        },
        AggregatorBonded {
            account: T::AccountId,
            bond: super::BalanceOf<T>,
        },
        /// A bonded aggregator advertised (or updated) its endpoint.
        AggregatorEndpointSet {
            account: T::AccountId,
        },
        /// P1: an account bonded as an audit verifier.
        VerifierBonded {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// P1: a verifier left the pool; the bond stays reserved (and
        /// slashable) until `claim_unbonded_verifier` after the delay.
        VerifierUnbonding {
            account: T::AccountId,
            release_at: BlockNumberFor<T>,
        },
        /// P1: a matured verifier unbond was released.
        VerifierUnbonded {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// P1: part of a verifier's bond was slashed (missed reveal, or a
        /// verdict overturned on challenge).
        VerifierSlashed {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// Part of an aggregator's `AGGREGATOR_RESERVE_ID` bond was slashed
        /// (proven misbehaviour reported by the aggregation pallet).
        AggregatorBondSlashed {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
            remaining: super::BalanceOf<T>,
        },
        /// An aggregator was removed from the leader-election registry
        /// (30%-tier slash).
        AggregatorEvicted {
            account: T::AccountId,
        },
        TaskRewardDrawn {
            task_id: TaskId,
            amount: super::BalanceOf<T>,
        },
        /// A task was created with `TaskProfile::ModelParallelExperimental`
        /// (spec 15): activations cross node boundaries — separate privacy
        /// claim, see docs/THREAT_MODEL.md.
        ExperimentalTaskProfile {
            task_id: TaskId,
        },
        /// A worker deregistered on a delayed chain: the bond stays
        /// reserved (and slashable) until `release_at`.
        WorkerUnbonding {
            account: T::AccountId,
            release_at: BlockNumberFor<T>,
        },
        /// A matured worker unbond released the remaining reserve.
        WorkerUnbonded {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// An aggregator started unbonding (leaves leader election now,
        /// bond claimable at `release_at`).
        AggregatorUnbonding {
            account: T::AccountId,
            release_at: BlockNumberFor<T>,
        },
        /// A matured aggregator unbond released the remaining reserve.
        AggregatorUnbonded {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// S2: a worker pre-committed the Merkle root of its local dataset
        /// shard for a task. Takes effect at `effective_from_epoch`, never
        /// the current one.
        DatasetCommitted {
            task_id: TaskId,
            account: T::AccountId,
            data_root: [u8; 32],
            n_records: u32,
            effective_from_epoch: u32,
            /// Retained in the event layout for compatibility. Spec-33 writes
            /// are immutable and therefore always emit `false` here.
            replaced: bool,
        },
        /// Spec 34: undrawn task funding returned to its creator on
        /// completion. Appended to preserve every pre-spec-34 event index.
        TaskRewardRefunded {
            task_id: TaskId,
            creator: T::AccountId,
            amount: super::BalanceOf<T>,
        },
        /// Spec 34: creator announced task shutdown. New commitments stop at
        /// `requested_at`; escrow refund also requires cooldown and a positive
        /// cross-pallet drain proof.
        TaskCompletionRequested {
            task_id: TaskId,
            requested_at: BlockNumberFor<T>,
            complete_after: BlockNumberFor<T>,
            drain_epoch: u32,
        },
        /// ADR 0050: a worker replaced its declared runtime fingerprints.
        WorkerRuntimeFingerprintsSet {
            account: T::AccountId,
            count: u32,
        },
        /// ADR 0050: a verifier replaced its declared runtime fingerprints.
        VerifierRuntimeFingerprintsSet {
            account: T::AccountId,
            count: u32,
        },
        /// spec 47: part of a worker's `WORKER_RESERVE_ID` bond was slashed
        /// because an audit closed inconclusive on a missing reveal digest —
        /// silence the worker alone could have ended inside a window that is
        /// provably closed on chain. Appended to preserve every pre-spec-47
        /// event index.
        WorkerBondSlashed {
            account: T::AccountId,
            amount: super::BalanceOf<T>,
            remaining: super::BalanceOf<T>,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        InvalidReliability,
        InvalidShardCapacity,
        InvalidShardCount,
        /// LOW-14: a task must require at least one training step.
        InvalidMinTrainSteps,
        /// MED-7: `crt_primes` must be pairwise distinct and each `> 1`.
        InvalidCrtPrimes,
        TaskNotFound,
        NoWorkersRegistered,
        /// Codex P2: registered workers exist but not every model shard could
        /// be placed (every remaining worker is at its concurrency cap), so
        /// assigning would leave shards that can never be trained.
        NotEnoughWorkers,
        TooManyAssignments,
        TooManyActiveWorkers,
        TooManyPendingTasks,
        /// HIGH-2: the concurrent task cap (`MaxActiveTasks`) was reached.
        TooManyActiveTasks,
        /// The v0→v1 `ActiveTaskCount` rewrite is still walking `Tasks`.
        /// Create/complete would race the final tally write (Codex P1).
        StorageMigrationInProgress,
        CrtPrimeCountMismatch,
        TaskAlreadyCompleted,
        V1TaskNotAllowed,
        SketchConfigMissing,
        SketchConfigUnexpected,
        InvalidSketchConfig,
        /// The worker could not reserve the required registration bond.
        InsufficientBond,
        /// Deregistration was attempted for an account with no active worker.
        WorkerNotRegistered,
        /// Epoch advancement requires the task to be in the Assigned state.
        TaskNotAssignable,
        /// LOW-11: a signed account may only auto-assign the current epoch,
        /// the upcoming one (`current + 1`), or an already-expired one — never
        /// arbitrarily far into the future.
        EpochNotCurrent,
        /// The task epoch counter would overflow.
        EpochOverflow,
        /// LOW-12: the task id counter would overflow (u64 exhausted).
        TaskIdOverflow,
        /// The account is already bonded as an aggregator.
        AggregatorAlreadyBonded,
        /// The task creator could not reserve the required reward escrow.
        InsufficientRewardBudget,
        /// Only the task creator (or Root) may manage the task lifecycle.
        NotTaskOwner,
        /// The bonded-aggregator registry is full.
        TooManyAggregators,
        /// The advertised endpoint exceeds `MAX_AGGREGATOR_ENDPOINT_LEN`.
        EndpointTooLong,
        /// The caller holds no aggregator bond.
        NotBondedAggregator,
        /// No matured or pending unbond exists for the caller.
        NoPendingUnbond,
        /// The unbonding delay has not elapsed yet.
        UnbondingDelayActive,
        /// The aggregator is already waiting out the unbonding delay.
        UnbondAlreadyPending,
        /// Spec 23: an evicted aggregator may not re-enter leader election
        /// until `UnbondingDelay` blocks have elapsed since the eviction.
        EvictionCooldownActive,
        /// P1: the account already holds a verifier bond.
        VerifierAlreadyBonded,
        /// P1: the account is not a bonded verifier.
        NotBondedVerifier,
        /// P1: the verifier pool is full (`MaxVerifiers`).
        TooManyVerifiers,
        /// S2: `data_root` was all-zero, or `n_records` was zero. An empty
        /// shard cannot answer any audit, so committing one is a
        /// configuration error, not a valid state.
        InvalidDatasetCommitment,
        /// The task's model description is degenerate (zero parameters, zero
        /// shards, or an all-zero model hash).
        InvalidModelSpec,
        /// S2: the caller is not assigned to this task, so it has no shard to
        /// commit. Registration alone is not enough — this codebase has no
        /// "join task" step; the scheduler attaches workers.
        WorkerNotAssignedToTask,
        /// S2: the caller's worker registration is missing or inactive.
        WorkerInactive,
        /// S8: `P_audit · f_slash · MinWorkerBond` does not cover
        /// `λ · expected_round_cost` — cheating on this task would be
        /// positive-EV, so the task is refused rather than run insecurely.
        InsufficientBondForRoundCost,
        /// S7: the requested privacy tier is declared but not enforceable on
        /// this chain (T2 needs an attestation verifier, T3 a ZK step
        /// verifier). Rejected rather than silently downgraded to T1 — a
        /// creator who believes no raw record leaves the silo, on a chain
        /// whose audit path reveals them, is worse off than one who was told
        /// no.
        PrivacyTierUnsupported,
        /// S8: the task declared no round cost and this chain does not allow
        /// unpriced tasks (`AllowUnpricedTasks = false`).
        RoundCostRequired,
        /// Spec 33: a `(task, worker)` dataset commitment is immutable for the
        /// task lifetime. Updating it could evict the root needed by an open
        /// audit or fraud challenge; changed data must use a new task.
        DatasetCommitmentImmutable,
        /// Spec 34: the creator's named reserve no longer matches the sum of
        /// its per-task escrow ledgers. Appended to preserve every pre-spec-34
        /// error index; refuse draw/refund rather than consuming a sibling
        /// task's backing or deleting the only recovery metadata.
        EscrowInvariantViolated,
        TaskCompletionAlreadyRequested,
        TaskCompletionNotRequested,
        TaskCompletionDelayActive,
        TaskCompletionInFlight,
        /// ADR 0050: a declared runtime fingerprint is all zero.
        InvalidRuntimeFingerprint,
        /// ADR 0050: the same runtime fingerprint was declared twice.
        DuplicateRuntimeFingerprint,
        /// spec 45: `epoch` 0 is the chain's pre-start sentinel. Rewards
        /// settlement never revisits epoch 0 (`settle_epoch_rewards_batch`
        /// skips `prev_epoch == 0`), so commitments admitted against an
        /// epoch-0 task could never settle — the task's escrow and reward
        /// pool would lock forever.
        InvalidEpoch,
        /// The worker still has an unresolved audit or an unsettled reward
        /// epoch that may slash its bond; retry once those resolve.
        WorkerLiabilityOutstanding,
        VerifierLiabilityOutstanding,
        RewardBearingTasksHalted,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Register the caller as a training worker, reserving the
        /// [`WORKER_RESERVE_ID`] bond.
        ///
        /// LOW-13: the self-reported `_reliability_bps` argument does NOT
        /// affect scoring — the chain stamps every worker with the configured
        /// [`Config::InitialWorkerReliabilityBps`] so reputation comes from
        /// audits (`note_worker_audit`), not from an untrusted signup claim.
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register_worker())]
        // Bond reservation and ActiveWorkers registration are multi-step
        // fallible writes: without a transaction, a full ActiveWorkers
        // buffer would leave the reserved bond stranded with no capability
        // record and no unbond path.
        #[frame_support::transactional]
        pub fn register_worker(
            origin: OriginFor<T>,
            gpu_memory_gb: u16,
            bandwidth_mbps: u32,
            _reliability_bps: u16,
            max_concurrent_shards: u16,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            // Bounds-check the (ignored) self-report so callers get a clear
            // error rather than a silently dropped out-of-range value.
            ensure!(_reliability_bps <= 10_000, Error::<T>::InvalidReliability);
            ensure!(max_concurrent_shards > 0, Error::<T>::InvalidShardCapacity);

            // Every registration/update replenishes slashable backing.
            // Cancelling a pending exit never clears outstanding liabilities.
            PendingWorkerUnbonds::<T>::remove(&who);
            let held = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&WORKER_RESERVE_ID, &who);
            let target = T::MinWorkerBond::get();
            if held < target {
                <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                    &WORKER_RESERVE_ID, &who, target.saturating_sub(held),
                ).map_err(|_| Error::<T>::InsufficientBond)?;
            }

            ActiveWorkers::<T>::try_mutate(|workers| -> DispatchResult {
                if !workers.contains(&who) {
                    workers
                        .try_push(who.clone())
                        .map_err(|_| Error::<T>::TooManyActiveWorkers)?;
                }
                Ok(())
            })?;

            let reliability_bps = WorkerReliability::<T>::get(&who)
                .or_else(|| WorkerCapabilities::<T>::get(&who).map(|c| c.reliability_bps))
                .unwrap_or_else(|| T::InitialWorkerReliabilityBps::get().min(10_000));
            WorkerReliability::<T>::insert(&who, reliability_bps);
            WorkerCapabilities::<T>::insert(
                &who,
                super::WorkerCapabilityData {
                    worker_id: who.clone(),
                    gpu_memory_gb,
                    bandwidth_mbps,
                    reliability_bps,
                    max_concurrent_shards,
                    active: true,
                },
            );

            Self::deposit_event(Event::WorkerRegistered {
                account: who,
                reliability_bps,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::set_worker_active())]
        // ActiveWorkers is updated before WorkerCapabilities; an unregistered
        // caller must not be able to leave a ghost entry behind on the
        // second write's error.
        #[frame_support::transactional]
        pub fn set_worker_active(origin: OriginFor<T>, active: bool) -> DispatchResult {
            let who = ensure_signed(origin)?;
            if active {
                ActiveWorkers::<T>::try_mutate(|workers| -> DispatchResult {
                    if !workers.contains(&who) {
                        workers
                            .try_push(who.clone())
                            .map_err(|_| Error::<T>::TooManyActiveWorkers)?;
                    }
                    Ok(())
                })?;
            } else {
                ActiveWorkers::<T>::mutate(|workers| {
                    if let Some(index) = workers.iter().position(|worker| worker == &who) {
                        workers.remove(index);
                    }
                });
                // ADR 0050: an inactive worker leaves the matching sets.
                WorkerRuntimeFingerprints::<T>::remove(&who);
            }

            WorkerCapabilities::<T>::try_mutate(&who, |worker| -> DispatchResult {
                let worker = worker.as_mut().ok_or(Error::<T>::NoWorkersRegistered)?;
                worker.active = active;
                Ok(())
            })?;

            Self::deposit_event(Event::WorkerActivityUpdated {
                account: who,
                active,
            });
            Ok(())
        }

        /// Create (and fund) a training task.
        ///
        /// Permissionless: any signed account may create a task, but it must
        /// escrow `reward_budget` (>= `MinTaskRewardBudget`) under
        /// [`TASK_RESERVE_ID`]. Worker rewards for this task are drawn from
        /// that escrow by the rewards pallet, so the protocol never mints
        /// rewards that nobody paid for.
        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::create_task())]
        // The pending-task index is written before the reward-budget reserve;
        // on reserve failure the pending entry must roll back with the call.
        #[frame_support::transactional]
        pub fn create_task(
            origin: OriginFor<T>,
            params: CreateTaskParams<ModelNameOf<T>, CrtPrimesOf<T>>,
            reward_budget: BalanceOf<T>,
        ) -> DispatchResult {
            let creator = ensure_signed(origin)?;
            Self::ensure_storage_migrated()?;
            if T::RewardsActive::get() {
                ensure!(
                    reward_budget >= T::MinTaskRewardBudget::get(),
                    Error::<T>::InsufficientRewardBudget
                );
            } else {
                ensure!(
                    reward_budget.is_zero(),
                    Error::<T>::RewardBearingTasksHalted
                );
            }
            ensure!(params.parameter_count > 0, Error::<T>::InvalidModelSpec);
            ensure!(
                params.model_hash.iter().any(|byte| *byte != 0),
                Error::<T>::InvalidModelSpec
            );
            ensure!(params.num_shards > 0, Error::<T>::InvalidShardCount);
            let required_assignments = u32::from(params.num_shards)
                .checked_mul(T::MinWorkersPerShard::get())
                .ok_or(Error::<T>::TooManyAssignments)?;
            ensure!(
                T::MinWorkersPerShard::get() > 0,
                Error::<T>::InvalidShardCount
            );
            ensure!(
                required_assignments <= T::MaxAssignmentsPerTask::get(),
                Error::<T>::TooManyAssignments
            );
            ensure!(
                params.num_shards as usize == params.crt_primes.len(),
                Error::<T>::CrtPrimeCountMismatch
            );
            // LOW-14: a zero-step task trains nothing; refuse it.
            ensure!(
                params.min_train_steps > 0 && params.min_train_steps <= T::MaxTrainSteps::get(),
                Error::<T>::InvalidMinTrainSteps
            );
            // spec 45: rewards settlement never revisits epoch 0, so an
            // epoch-0 task's escrow and reward pool would lock forever.
            ensure!(params.epoch > 0, Error::<T>::InvalidEpoch);
            // MED-7: CRT primes must be pairwise distinct and prime. Since spec
            // 44 (ADR 0055) nothing consumes them beyond the shard count, but
            // the admission rule is kept so the legacy field stays well formed
            // and the Tasks layout is unchanged.
            ensure!(
                params.crt_primes.iter().all(|p| super::is_prime_u64(*p))
                    && params.crt_primes.iter().enumerate().all(|(i, p)| params
                        .crt_primes
                        .iter()
                        .skip(i + 1)
                        .all(|q| p != q)),
                Error::<T>::InvalidCrtPrimes
            );
            Self::validate_verification_profile(
                params.verification_profile,
                params.sketch_config.as_ref(),
            )?;
            Self::ensure_economically_deterred(params.expected_round_cost)?;
            if T::RewardsActive::get() {
                let base_reward = T::MaxRewardPerCommitment::get();
                ensure!(
                    base_reward > 0 && reward_budget.saturated_into::<u128>() % base_reward == 0,
                    Error::<T>::InsufficientRewardBudget
                );
            }
            // S7: refuse a tier whose promise nothing on this chain keeps.
            // Silently downgrading to T1 would be worse than rejecting: the
            // creator would believe raw records never leave the silo while
            // the audit path reveals them exactly as it does for T1.
            ensure!(
                params.privacy_tier == crate::PrivacyTier::SpotCheck,
                Error::<T>::PrivacyTierUnsupported
            );
            // HIGH-2: cap the number of concurrently active tasks so the
            // per-task index storage cannot grow without bound.
            ensure!(
                ActiveTaskCount::<T>::get() < T::MaxActiveTasks::get(),
                Error::<T>::TooManyActiveTasks
            );

            let task_id = NextTaskId::<T>::get();
            let next_id = task_id.checked_add(1).ok_or(Error::<T>::TaskIdOverflow)?;
            PendingTasksByEpoch::<T>::try_mutate(params.epoch, |pending| -> DispatchResult {
                pending
                    .try_push(task_id)
                    .map_err(|_| Error::<T>::TooManyPendingTasks)?;
                Ok(())
            })?;
            <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                &TASK_RESERVE_ID,
                &creator,
                reward_budget,
            )
            .map_err(|_| Error::<T>::InsufficientRewardBudget)?;
            TaskCreators::<T>::insert(task_id, &creator);
            TaskRewardEscrow::<T>::insert(task_id, reward_budget);
            CreatorRewardEscrowTotal::<T>::mutate(&creator, |total| {
                *total = total.saturating_add(reward_budget);
            });
            NextTaskId::<T>::put(next_id);

            let task = super::TrainingTaskData {
                id: task_id,
                epoch: params.epoch,
                model_hash: params.model_hash,
                model: ModelSpecData {
                    name: params.model_name,
                    parameter_count: params.parameter_count,
                    num_shards: params.num_shards,
                    model_hash: params.model_hash,
                },
                min_train_steps: params.min_train_steps,
                crt_primes: params.crt_primes,
                status: TaskStatus::Pending,
                verification_profile: params.verification_profile,
                sketch_config: params.sketch_config,
                expected_round_cost: params.expected_round_cost,
                task_profile: params.task_profile,
                privacy_tier: params.privacy_tier,
            };

            Tasks::<T>::insert(task_id, task);
            ActiveTaskCount::<T>::mutate(|count| *count = count.saturating_add(1));
            if params.task_profile == super::TaskProfile::ModelParallelExperimental {
                // Flagged loudly: this profile carries a SEPARATE privacy
                // claim (activations cross node boundaries) — see
                // docs/THREAT_MODEL.md.
                Self::deposit_event(Event::ExperimentalTaskProfile { task_id });
            }
            Self::deposit_event(Event::TaskCreated {
                task_id,
                num_shards: params.num_shards,
                creator,
                reward_budget,
            });
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::assign_task(T::MaxAssignmentsPerTask::get())
            .saturating_add(Pallet::<T>::runtime_fingerprint_filter_weight(1)))]
        pub fn assign_task(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::ensure_root_or_task_creator(origin, task_id)?;

            let mut task = Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            // HIGH-1: only a Pending task may be assigned. An Assigned or
            // Completed task must not be re-assigned (which would overwrite
            // its live `TaskAssignments` with a fresh schedule).
            ensure!(
                task.status == TaskStatus::Pending,
                Error::<T>::TaskNotAssignable
            );

            let workers = Self::active_worker_capabilities();
            ensure!(!workers.is_empty(), Error::<T>::NoWorkersRegistered);
            // ADR 0050: only workers that declared the task policy's runtime
            // fingerprint. The full-schedule check below runs on the filtered
            // set, so too few matching workers is `NotEnoughWorkers`, never a
            // partial schedule.
            let workers = Self::workers_for_task(task_id, Self::with_runtime_fingerprints(workers))
                .ok_or(Error::<T>::NotEnoughWorkers)?;

            let expected_assignments = u32::from(task.model.num_shards)
                .checked_mul(T::MinWorkersPerShard::get())
                .ok_or(Error::<T>::TooManyAssignments)?;
            let assignments = assign_shards(&task, &workers, T::MinWorkersPerShard::get())
                .ok_or(Error::<T>::NotEnoughWorkers)?;
            // Codex P2: never commit a PARTIAL schedule. If the shards that
            // could not be placed are still marked Assigned, the task runs
            // with shards no worker can ever commit or aggregate.
            ensure!(
                assignments.len() as u32 == expected_assignments,
                Error::<T>::NotEnoughWorkers
            );
            let assignments =
                BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::try_from(assignments)
                    .map_err(|_| Error::<T>::TooManyAssignments)?;

            task.status = TaskStatus::Assigned;
            let task_epoch = task.epoch;
            Tasks::<T>::insert(task_id, task);
            // spec 46: the first training epoch's grace window starts at
            // assignment — the moment workers can act on it.
            TaskEpochStartedAt::<T>::insert(task_id, frame_system::Pallet::<T>::block_number());
            let num_assignments = assignments.len() as u32;
            TaskAssignments::<T>::insert(task_id, assignments);
            Self::remove_pending_task(task_epoch, task_id);
            Self::deposit_event(Event::TaskAssigned {
                task_id,
                num_assignments,
            });
            Ok(())
        }

        /// ADR 0050: replace the runtime fingerprints this active worker can
        /// train under. An empty list clears them. Self-declared: the set is
        /// an eligibility filter, not evidence. A worker that lies fails its
        /// own execution-profile preflight and misses rounds.
        #[pallet::call_index(19)]
        #[pallet::weight(Weight::from_parts(25_000_000, 0)
            .saturating_add(T::DbWeight::get().reads_writes(1, 1)))]
        pub fn set_worker_runtime_fingerprints(
            origin: OriginFor<T>,
            fingerprints: crate::RuntimeFingerprints,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let capability =
                WorkerCapabilities::<T>::get(&who).ok_or(Error::<T>::WorkerNotRegistered)?;
            ensure!(capability.active, Error::<T>::WorkerInactive);
            Self::validate_runtime_fingerprints(&fingerprints)?;
            let count = fingerprints.len() as u32;
            if fingerprints.is_empty() {
                WorkerRuntimeFingerprints::<T>::remove(&who);
            } else {
                WorkerRuntimeFingerprints::<T>::insert(&who, fingerprints);
            }
            Self::deposit_event(Event::WorkerRuntimeFingerprintsSet {
                account: who,
                count,
            });
            Ok(())
        }

        /// ADR 0050: replace the runtime fingerprints this pooled verifier
        /// can replay under. An empty list clears them. A verifier that lies
        /// abstains when it replays, so it cannot move a verdict.
        #[pallet::call_index(20)]
        #[pallet::weight(Weight::from_parts(25_000_000, 0)
            .saturating_add(T::DbWeight::get().reads_writes(1, 1))
            .saturating_add(crate::weights::verifier_index_refresh_weight::<T>()))]
        pub fn set_verifier_runtime_fingerprints(
            origin: OriginFor<T>,
            fingerprints: crate::RuntimeFingerprints,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                VerifierList::<T>::get().contains(&who),
                Error::<T>::NotBondedVerifier
            );
            Self::validate_runtime_fingerprints(&fingerprints)?;
            let count = fingerprints.len() as u32;
            let previous = VerifierRuntimeFingerprints::<T>::get(&who);
            if fingerprints.is_empty() {
                VerifierRuntimeFingerprints::<T>::remove(&who);
            } else {
                VerifierRuntimeFingerprints::<T>::insert(&who, fingerprints);
            }
            Self::refresh_verifier_fingerprint_index(&who, &previous)?;
            Self::deposit_event(Event::VerifierRuntimeFingerprintsSet {
                account: who,
                count,
            });
            Ok(())
        }

        /// Start a two-phase task shutdown without invalidating work already
        /// admitted on chain. New commitments stop immediately; previously
        /// admitted aggregation, audit, and reward work remains executable and
        /// must drain before the undrawn escrow can be refunded.
        #[pallet::call_index(18)]
        #[pallet::weight(T::WeightInfo::request_task_completion(T::MaxAssignmentsPerTask::get()))]
        #[frame_support::transactional]
        pub fn request_task_completion(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::ensure_storage_migrated()?;
            Self::ensure_root_or_task_creator(origin, task_id)?;
            let task = Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssignable
            );
            ensure!(
                !TaskCompletionRequests::<T>::contains_key(task_id),
                Error::<T>::TaskCompletionAlreadyRequested
            );

            let now = frame_system::Pallet::<T>::block_number();
            let complete_after = now.saturating_add(T::TaskCompletionCooldownBlocks::get());
            TaskCompletionRequests::<T>::insert(
                task_id,
                super::TaskCompletionData {
                    requested_at: now,
                    complete_after,
                    drain_epoch: task.epoch,
                },
            );
            <T::TaskCompletionObserver as super::TaskCompletionObserver>::on_requested(
                task_id, task.epoch,
            )?;
            Self::deposit_event(Event::TaskCompletionRequested {
                task_id,
                requested_at: now,
                complete_after,
                drain_epoch: task.epoch,
            });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight(T::WeightInfo::complete_task(T::MaxAssignmentsPerTask::get()))]
        #[frame_support::transactional]
        pub fn complete_task(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            Self::ensure_storage_migrated()?;
            if ensure_root(origin.clone()).is_err() {
                ensure_signed(origin)?;
            }
            let status = Tasks::<T>::get(task_id)
                .ok_or(Error::<T>::TaskNotFound)?
                .status;
            ensure!(
                status != TaskStatus::Completed,
                Error::<T>::TaskAlreadyCompleted
            );
            ensure!(
                status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssignable
            );
            let completion = TaskCompletionRequests::<T>::get(task_id)
                .ok_or(Error::<T>::TaskCompletionNotRequested)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= completion.complete_after,
                Error::<T>::TaskCompletionDelayActive
            );
            ensure!(
                <T::TaskCompletionGuard as super::TaskCompletionGuard>::is_drained(
                    task_id,
                    completion.drain_epoch,
                ),
                Error::<T>::TaskCompletionInFlight
            );

            Tasks::<T>::try_mutate(task_id, |task| -> DispatchResult {
                let task = task.as_mut().ok_or(Error::<T>::TaskNotFound)?;
                // MED-3: only an Assigned task is completeable. A Pending task
                // was never scheduled and a Completed one is already done.
                ensure!(
                    task.status != TaskStatus::Completed,
                    Error::<T>::TaskAlreadyCompleted
                );
                ensure!(
                    task.status == TaskStatus::Assigned,
                    Error::<T>::TaskNotAssignable
                );
                Self::remove_pending_task(task.epoch, task_id);
                task.status = TaskStatus::Completed;
                Ok(())
            })?;

            // HIGH-2: release the per-task index storage so completed tasks
            // cannot accumulate unbounded records. Only the UNDRAWN remainder
            // is returned: funding already moved into the reward pot remains
            // available to unsettled/claimable workers after task completion.
            //
            // This call is transactional because `unreserve_named` is
            // best-effort. If the named reserve and per-task ledger ever drift,
            // roll the task status and every cleanup write back instead of
            // deleting the only metadata that can recover the stranded funds.
            TaskAssignments::<T>::remove(task_id);
            // spec 46: terminal state has no current epoch; reclaim the
            // epoch-start stamp alongside the other per-task index storage.
            TaskEpochStartedAt::<T>::remove(task_id);
            let creator =
                TaskCreators::<T>::get(task_id).ok_or(Error::<T>::EscrowInvariantViolated)?;
            ensure!(
                TaskRewardEscrow::<T>::contains_key(task_id),
                Error::<T>::EscrowInvariantViolated
            );
            let leftover = TaskRewardEscrow::<T>::get(task_id);
            let creator_total = CreatorRewardEscrowTotal::<T>::get(&creator);
            let named_reserve = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&TASK_RESERVE_ID, &creator);
            ensure!(
                creator_total >= leftover && named_reserve == creator_total,
                Error::<T>::EscrowInvariantViolated
            );
            let remainder = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::unreserve_named(&TASK_RESERVE_ID, &creator, leftover);
            ensure!(remainder.is_zero(), Error::<T>::EscrowInvariantViolated);
            let remaining_creator_total = creator_total.saturating_sub(leftover);
            if remaining_creator_total.is_zero() {
                CreatorRewardEscrowTotal::<T>::remove(&creator);
            } else {
                CreatorRewardEscrowTotal::<T>::insert(&creator, remaining_creator_total);
            }
            <T::TaskCompletionObserver as super::TaskCompletionObserver>::on_completed(
                task_id,
                completion.drain_epoch,
            );
            TaskCreators::<T>::remove(task_id);
            TaskRewardEscrow::<T>::remove(task_id);
            TaskCompletionRequests::<T>::remove(task_id);
            if !leftover.is_zero() {
                Self::deposit_event(Event::TaskRewardRefunded {
                    task_id,
                    creator,
                    amount: leftover,
                });
            }
            ActiveTaskCount::<T>::mutate(|count| *count = count.saturating_sub(1));

            Self::deposit_event(Event::TaskCompleted { task_id });
            Ok(())
        }

        #[pallet::call_index(5)]
        #[pallet::weight({
            Pallet::<T>::assignment_page_weight(*max_tasks)
        })]
        /// Permissionless bounded assignment crank: anybody may push pending
        /// tasks of `epoch` through the deterministic scheduler.
        pub fn auto_assign_epoch_tasks(
            origin: OriginFor<T>,
            epoch: u32,
            max_tasks: u32,
        ) -> DispatchResult {
            if ensure_root(origin.clone()).is_ok() {
                Self::auto_assign_pending_tasks_bounded(epoch, max_tasks);
                return Ok(());
            }
            ensure_signed(origin)?;
            // LOW-11 (Codex P1): a signed account may only crank the current
            // epoch, the upcoming one, or an already-expired one. The
            // `current + 1` window keeps the default deploy flow working (a
            // task created for the next epoch before it starts, e.g.
            // deploy_task.py at chain epoch 0 for epoch 1) while still
            // blocking arbitrarily-far-ahead scheduling.
            ensure!(
                epoch <= Self::current_epoch().saturating_add(1),
                Error::<T>::EpochNotCurrent
            );
            Self::auto_assign_pending_tasks_bounded(epoch, max_tasks);
            Ok(())
        }

        /// Deregister the caller. With a zero [`UnbondingDelay`] (dev
        /// chains) the remaining bond unreserves immediately (pre-spec-20
        /// behaviour). With a non-zero delay (production) the worker leaves
        /// active service NOW but the bond stays reserved — and slashable
        /// by late-landing audits — until `claim_unbonded_worker` after the
        /// delay. This closes the "cheat, then exit before the
        /// probabilistic audit resolves" escape (A2 of
        /// docs/PRODUCTION_READINESS.md).
        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::deregister_worker())]
        pub fn deregister_worker(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                WorkerCapabilities::<T>::contains_key(&who),
                Error::<T>::WorkerNotRegistered
            );

            ActiveWorkers::<T>::mutate(|workers| {
                if let Some(index) = workers.iter().position(|worker| worker == &who) {
                    workers.remove(index);
                }
            });
            if let Some(capability) = WorkerCapabilities::<T>::get(&who) {
                WorkerReliability::<T>::insert(&who, capability.reliability_bps);
            }
            WorkerCapabilities::<T>::remove(&who);
            WorkerRuntimeFingerprints::<T>::remove(&who);

            let delay = UnbondingDelay::<T>::get();
            // A zero delay releases instantly only when nothing can still
            // slash the bond; otherwise park it for `claim_unbonded_worker`.
            let liable = <T::WorkerUnbondGuard as super::WorkerUnbondGuard<T::AccountId>>::has_outstanding_liability(&who);
            if delay.is_zero() && !liable {
                let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                    T::AccountId,
                >>::reserved_balance_named(&WORKER_RESERVE_ID, &who);
                let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                    T::AccountId,
                >>::unreserve_named(&WORKER_RESERVE_ID, &who, reserved);
                Self::deposit_event(Event::WorkerDeregistered { account: who });
            } else {
                let release_at = frame_system::Pallet::<T>::block_number().saturating_add(delay);
                PendingWorkerUnbonds::<T>::insert(&who, release_at);
                Self::deposit_event(Event::WorkerUnbonding {
                    account: who,
                    release_at,
                });
            }
            Ok(())
        }

        /// Release a matured worker unbond: unreserves whatever the audit /
        /// slashing paths left of the `WORKER_RESERVE_ID` reserve.
        #[pallet::call_index(11)]
        #[pallet::weight(T::WeightInfo::claim_unbonded_worker())]
        pub fn claim_unbonded_worker(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let release_at =
                PendingWorkerUnbonds::<T>::get(&who).ok_or(Error::<T>::NoPendingUnbond)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= release_at,
                Error::<T>::UnbondingDelayActive
            );
            ensure!(
                !<T::WorkerUnbondGuard as super::WorkerUnbondGuard<T::AccountId>>::has_outstanding_liability(&who),
                Error::<T>::WorkerLiabilityOutstanding
            );
            PendingWorkerUnbonds::<T>::remove(&who);
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&WORKER_RESERVE_ID, &who);
            let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::unreserve_named(&WORKER_RESERVE_ID, &who, reserved);
            Self::deposit_event(Event::WorkerUnbonded {
                account: who,
                amount: reserved,
            });
            Ok(())
        }

        /// Start unbonding the caller's aggregator bond: leaves the
        /// leader-election registry (and endpoint discovery) immediately;
        /// the bond stays reserved — and slashable by the aggregation
        /// pallet — until `claim_unbonded_aggregator` after the delay.
        /// With a zero delay (dev chains) the bond releases immediately.
        #[pallet::call_index(12)]
        #[pallet::weight(T::WeightInfo::unbond_aggregator())]
        pub fn unbond_aggregator(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::NotBondedAggregator
            );
            ensure!(
                !PendingAggregatorUnbonds::<T>::contains_key(&who),
                Error::<T>::UnbondAlreadyPending
            );

            AggregatorList::<T>::mutate(|list| {
                if let Some(index) = list.iter().position(|entry| entry == &who) {
                    list.remove(index);
                }
            });
            AggregatorEndpoints::<T>::remove(&who);

            let delay = UnbondingDelay::<T>::get();
            if delay.is_zero() {
                AggregatorBonds::<T>::remove(&who);
                let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                    T::AccountId,
                >>::reserved_balance_named(
                    &AGGREGATOR_RESERVE_ID, &who
                );
                let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                    T::AccountId,
                >>::unreserve_named(&AGGREGATOR_RESERVE_ID, &who, reserved);
                Self::deposit_event(Event::AggregatorUnbonded {
                    account: who,
                    amount: reserved,
                });
            } else {
                let release_at = frame_system::Pallet::<T>::block_number().saturating_add(delay);
                PendingAggregatorUnbonds::<T>::insert(&who, release_at);
                Self::deposit_event(Event::AggregatorUnbonding {
                    account: who,
                    release_at,
                });
            }
            Ok(())
        }

        /// Release a matured aggregator unbond: removes the bond record and
        /// unreserves whatever slashing left of the reserve.
        #[pallet::call_index(13)]
        #[pallet::weight(T::WeightInfo::claim_unbonded_aggregator())]
        pub fn claim_unbonded_aggregator(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let release_at =
                PendingAggregatorUnbonds::<T>::get(&who).ok_or(Error::<T>::NoPendingUnbond)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= release_at,
                Error::<T>::UnbondingDelayActive
            );
            PendingAggregatorUnbonds::<T>::remove(&who);
            AggregatorBonds::<T>::remove(&who);
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&AGGREGATOR_RESERVE_ID, &who);
            let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::unreserve_named(&AGGREGATOR_RESERVE_ID, &who, reserved);
            Self::deposit_event(Event::AggregatorUnbonded {
                account: who,
                amount: reserved,
            });
            Ok(())
        }

        /// Reserve the audit-verifier bond, joining the sampling pool from
        /// which per-audit committees are drawn (P1 of
        /// docs/FLPOW_SECURITY.md).
        ///
        /// Deliberately open to any account with the bond: independence from
        /// the block-producing set is the entire point. Being a validator
        /// neither grants nor blocks verifier status.
        #[pallet::call_index(14)]
        #[pallet::weight(T::WeightInfo::bond_verifier())]
        #[frame_support::transactional]
        pub fn bond_verifier(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            // A verifier waiting out its unbond may re-bond, cancelling it.
            PendingVerifierUnbonds::<T>::remove(&who);

            let bond = T::MinVerifierBond::get();
            let held = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&VERIFIER_RESERVE_ID, &who);
            if held < bond {
                <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                    &VERIFIER_RESERVE_ID,
                    &who,
                    bond.saturating_sub(held),
                )
                .map_err(|_| Error::<T>::InsufficientBond)?;
            }
            VerifierList::<T>::try_mutate(|list| -> DispatchResult {
                if !list.contains(&who) {
                    list.try_push(who.clone())
                        .map_err(|_| Error::<T>::TooManyVerifiers)?;
                }
                Ok(())
            })?;
            VerifierBonds::<T>::insert(&who, bond);
            // A re-bond that tops up a slashed bond, or cancels a pending
            // unbond, can make a declared verifier eligible again.
            let declared = VerifierRuntimeFingerprints::<T>::get(&who);
            Self::refresh_verifier_fingerprint_index(&who, &declared)?;
            Self::deposit_event(Event::VerifierBonded {
                account: who,
                amount: bond,
            });
            Ok(())
        }

        /// Leave the verifier pool. The bond stays RESERVED (and slashable)
        /// until `claim_unbonded_verifier`.
        ///
        /// Unlike the worker/aggregator paths this ALWAYS parks the bond,
        /// even when `UnbondingDelay` is zero — the dev/test runtime value
        /// and the value in every mock. A zero-delay "release now" branch would
        /// remove `VerifierBonds` immediately, after which the missed-reveal
        /// slash finds nothing to slash and skipping a reveal is free.
        #[pallet::call_index(15)]
        #[pallet::weight(T::WeightInfo::unbond_verifier())]
        pub fn unbond_verifier(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                VerifierBonds::<T>::contains_key(&who),
                Error::<T>::NotBondedVerifier
            );
            ensure!(
                !PendingVerifierUnbonds::<T>::contains_key(&who),
                Error::<T>::UnbondAlreadyPending
            );
            VerifierList::<T>::mutate(|list| {
                if let Some(index) = list.iter().position(|entry| entry == &who) {
                    list.remove(index);
                }
            });
            // ADR 0050: a verifier leaving the pool leaves the matching sets;
            // a re-bond must re-declare.
            let previous = VerifierRuntimeFingerprints::<T>::take(&who);
            let release_at = frame_system::Pallet::<T>::block_number()
                .saturating_add(UnbondingDelay::<T>::get());
            PendingVerifierUnbonds::<T>::insert(&who, release_at);
            Self::refresh_verifier_fingerprint_index(&who, &previous)?;
            Self::deposit_event(Event::VerifierUnbonding {
                account: who,
                release_at,
            });
            Ok(())
        }

        /// Release a matured verifier unbond.
        #[pallet::call_index(16)]
        #[pallet::weight(T::WeightInfo::claim_unbonded_verifier())]
        pub fn claim_unbonded_verifier(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let release_at =
                PendingVerifierUnbonds::<T>::get(&who).ok_or(Error::<T>::NoPendingUnbond)?;
            ensure!(
                frame_system::Pallet::<T>::block_number() >= release_at,
                Error::<T>::UnbondingDelayActive
            );
            ensure!(
                !<T::VerifierUnbondGuard as super::VerifierUnbondGuard<T::AccountId>>::has_outstanding_liability(&who),
                Error::<T>::VerifierLiabilityOutstanding
            );
            PendingVerifierUnbonds::<T>::remove(&who);
            VerifierBonds::<T>::remove(&who);
            let previous = VerifierRuntimeFingerprints::<T>::take(&who);
            Self::refresh_verifier_fingerprint_index(&who, &previous)?;
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&VERIFIER_RESERVE_ID, &who);
            let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::unreserve_named(&VERIFIER_RESERVE_ID, &who, reserved);
            Self::deposit_event(Event::VerifierUnbonded {
                account: who,
                amount: reserved,
            });
            Ok(())
        }

        /// S2: pre-commit the Merkle root of this worker's local dataset
        /// shard for `task_id` (docs/FLPOW_SECURITY.md S2).
        ///
        /// `data_root` = `MerkleRoot(H(salt ‖ record_j))` over the shard;
        /// `salt` is worker-chosen and revealed only under audit, so the
        /// committed record hashes cannot be dictionary-attacked against a
        /// public dataset. `n_records` is public and caps the `num_samples` a
        /// commitment may declare.
        ///
        /// This needs its own call because **there is no "join task" step in
        /// this codebase**: workers register globally and the deterministic
        /// scheduler attaches them (`assign_task` / `auto_assign_epoch_tasks`),
        /// so the call gates on live registration AND presence in
        /// `TaskAssignments`.
        ///
        /// The commitment takes effect at `task.epoch + 1`, never the current
        /// epoch. That is the whole point: a worker selected for audit must
        /// not be able to publish a fabricated dataset that retroactively
        /// covers the round being audited. The first commitment is immutable
        /// for this `(task, worker)` until the task ends: allowing replacements
        /// would let repeated updates evict the root an open audit/challenge
        /// needs. An exact retry is an idempotent no-op; changed data requires a
        /// new task.
        #[pallet::call_index(17)]
        #[pallet::weight(T::WeightInfo::commit_task_dataset())]
        pub fn commit_task_dataset(
            origin: OriginFor<T>,
            task_id: TaskId,
            data_root: [u8; 32],
            n_records: u32,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                data_root.iter().any(|byte| *byte != 0) && n_records > 0,
                Error::<T>::InvalidDatasetCommitment
            );
            let task = Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status != TaskStatus::Completed,
                Error::<T>::TaskAlreadyCompleted
            );
            let capability =
                WorkerCapabilities::<T>::get(&who).ok_or(Error::<T>::WorkerNotRegistered)?;
            ensure!(capability.active, Error::<T>::WorkerInactive);
            ensure!(
                TaskAssignments::<T>::get(task_id)
                    .iter()
                    .any(|assignment| assignment.worker_id == who),
                Error::<T>::WorkerNotAssignedToTask
            );

            let existing = WorkerDatasetCommitments::<T>::get(task_id, &who);
            if let Some(existing) = existing {
                ensure!(
                    existing.data_root == data_root && existing.n_records == n_records,
                    Error::<T>::DatasetCommitmentImmutable
                );
                return Ok(());
            }

            let effective_from_epoch = task.epoch.saturating_add(1);
            WorkerDatasetCommitments::<T>::insert(
                task_id,
                &who,
                super::DatasetCommitmentData {
                    data_root,
                    n_records,
                    effective_from_epoch,
                    committed_at: frame_system::Pallet::<T>::block_number(),
                    previous: None,
                },
            );
            Self::deposit_event(Event::DatasetCommitted {
                task_id,
                account: who,
                data_root,
                n_records,
                effective_from_epoch,
                replaced: false,
            });
            Ok(())
        }

        /// Reserve the aggregator bond, enabling this account to post round
        /// records (Phase A of docs/AGGREGATOR_DECENTRALIZATION.md).
        ///
        /// M4: optionally advertises the aggregator's gRPC `endpoint`
        /// (bounded byte string, e.g. `host:port`) for on-chain leader
        /// endpoint discovery; may also be set later via
        /// `set_aggregator_endpoint`.
        #[pallet::call_index(7)]
        #[pallet::weight(T::WeightInfo::bond_aggregator())]
        // Bond reservation precedes the bounded AggregatorList push; a full
        // list must roll the reserve back rather than stranding it.
        #[frame_support::transactional]
        pub fn bond_aggregator(origin: OriginFor<T>, endpoint: Option<Vec<u8>>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            // A bonded aggregator may not double-bond — EXCEPT one waiting
            // out the unbonding delay, whose re-bond cancels the unbond
            // (the reserve never left; only a post-slash shortfall is
            // topped up below).
            let rebonding = PendingAggregatorUnbonds::<T>::take(&who).is_some();
            ensure!(
                rebonding || !AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::AggregatorAlreadyBonded
            );
            // An evicted aggregator must serve out the unbonding window
            // before it can be elected leader again (spec 23).
            if let Some(evicted_at) = EvictedAggregators::<T>::get(&who) {
                let now = frame_system::Pallet::<T>::block_number();
                let release_at = evicted_at.saturating_add(UnbondingDelay::<T>::get());
                ensure!(now >= release_at, Error::<T>::EvictionCooldownActive);
                EvictedAggregators::<T>::remove(&who);
            }
            let bounded_endpoint = endpoint
                .map(|bytes| {
                    BoundedVec::<u8, ConstU32<{ super::MAX_AGGREGATOR_ENDPOINT_LEN }>>::try_from(
                        bytes,
                    )
                    .map_err(|_| Error::<T>::EndpointTooLong)
                })
                .transpose()?;
            let bond = T::MinAggregatorBond::get();
            let held = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&AGGREGATOR_RESERVE_ID, &who);
            if held < bond {
                <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                    &AGGREGATOR_RESERVE_ID,
                    &who,
                    bond.saturating_sub(held),
                )
                .map_err(|_| Error::<T>::InsufficientBond)?;
            }
            AggregatorList::<T>::try_mutate(|list| -> DispatchResult {
                list.try_push(who.clone())
                    .map_err(|_| Error::<T>::TooManyAggregators)?;
                Ok(())
            })?;
            AggregatorBonds::<T>::insert(&who, bond);
            if let Some(bounded) = bounded_endpoint {
                AggregatorEndpoints::<T>::insert(&who, bounded);
                Self::deposit_event(Event::AggregatorEndpointSet {
                    account: who.clone(),
                });
            }
            Self::deposit_event(Event::AggregatorBonded { account: who, bond });
            Ok(())
        }

        // NOTE(M2): call_index 8 (`record_round`) and call_index 9
        // (`rotate_aggregator`) were removed; the aggregation pallet's
        // `propose_aggregate`/`finalize_unattested` and `crank_round`
        // (attempt bump = leader rotation) supersede them. Indices 8/9 are
        // retired, not reused (testnet reset; spec_version bump).

        /// Advertise (or update) the caller's aggregator endpoint (M4
        /// endpoint discovery). Requires an existing aggregator bond.
        #[pallet::call_index(10)]
        #[pallet::weight(T::WeightInfo::set_aggregator_endpoint())]
        pub fn set_aggregator_endpoint(origin: OriginFor<T>, endpoint: Vec<u8>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::NotBondedAggregator
            );
            let bounded =
                BoundedVec::<u8, ConstU32<{ super::MAX_AGGREGATOR_ENDPOINT_LEN }>>::try_from(
                    endpoint,
                )
                .map_err(|_| Error::<T>::EndpointTooLong)?;
            AggregatorEndpoints::<T>::insert(&who, bounded);
            Self::deposit_event(Event::AggregatorEndpointSet { account: who });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn ensure_storage_migrated() -> DispatchResult {
            // Cursor present ⇔ a multi-block walk is in flight. A missing
            // cursor is either "never started" (fresh chain) or "finished"
            // (version already current); both may create/complete.
            ensure!(
                ActiveTaskMigrateCursor::<T>::get().is_none(),
                Error::<T>::StorageMigrationInProgress
            );
            Ok(())
        }

        /// Walk at most [`ACTIVE_TASK_MIGRATE_LIMIT`] `Tasks` keys per block
        /// and count non-completed ones. The upgrade block only starts the
        /// walk; `on_initialize` continues it so a large completed-task
        /// history cannot blow the block weight (Codex P1).
        pub(crate) fn migrate_active_task_count_batch() -> Weight {
            if StorageVersion::get::<Pallet<T>>() >= STORAGE_VERSION {
                return Weight::zero();
            }

            let prefix = Tasks::<T>::final_prefix();
            let starting = ActiveTaskMigrateCursor::<T>::get().is_none();
            let mut previous: Vec<u8> = ActiveTaskMigrateCursor::<T>::get()
                .map(|cursor| cursor.into_inner())
                .unwrap_or_else(|| prefix.to_vec());
            let mut tally = ActiveTaskMigrateCount::<T>::get();
            let mut visited = 0u32;
            let mut reads = 2u64;
            let mut writes = 0u64;
            let mut finished = false;

            if starting {
                // Cheap: seed CurrentEpoch on the first batch so a mid-epoch
                // upgrade is not stuck at 0 until the scan finishes.
                CurrentEpoch::<T>::put(T::EpochProvider::get());
                writes = writes.saturating_add(1);
            }

            while visited < ACTIVE_TASK_MIGRATE_LIMIT {
                match sp_io::storage::next_key(&previous) {
                    Some(next) if next.starts_with(&prefix) => {
                        visited = visited.saturating_add(1);
                        reads = reads.saturating_add(1);
                        if let Some(raw) = frame_support::storage::unhashed::get_raw(&next) {
                            reads = reads.saturating_add(1);
                            if let Ok(task) = TrainingTaskOf::<T>::decode(&mut &raw[..])
                                && task.status != TaskStatus::Completed
                            {
                                tally = tally.saturating_add(1);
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
                ActiveTaskCount::<T>::put(tally);
                ActiveTaskMigrateCursor::<T>::kill();
                ActiveTaskMigrateCount::<T>::kill();
                STORAGE_VERSION.put::<Pallet<T>>();
                writes = writes.saturating_add(4);
            } else if let Ok(cursor) = BoundedVec::<u8, ConstU32<512>>::try_from(previous) {
                ActiveTaskMigrateCursor::<T>::put(cursor);
                ActiveTaskMigrateCount::<T>::put(tally);
                writes = writes.saturating_add(2);
            }

            T::DbWeight::get()
                .reads_writes(reads, writes)
                .saturating_add(Weight::from_parts(10_000, 0))
        }

        pub fn assignments_for(
            task_id: TaskId,
        ) -> BoundedVec<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask> {
            TaskAssignments::<T>::get(task_id)
        }

        /// Fail-closed cohort check for consumers of assignment storage.
        ///
        /// This is intentionally re-checked at commitment admission instead
        /// of trusting only the scheduler. A spec-37 chain upgraded in place
        /// can still contain legacy singleton assignments; those tasks must
        /// remain unusable until operators drain/reset them rather than
        /// silently bypassing protocol-6 threshold unmasking.
        pub fn shard_has_required_cohort(task_id: TaskId, shard_index: u16) -> bool {
            let assignments = TaskAssignments::<T>::get(task_id);
            Self::assignments_have_required_cohort(&assignments, shard_index)
        }

        /// Validate an already-loaded assignment snapshot without performing
        /// a second storage read. Consumers that need both membership and the
        /// cohort guard should load `TaskAssignments` once, establish the
        /// worker membership, then call this helper on those same immutable
        /// bytes.
        pub fn assignments_have_required_cohort(
            assignments: &[ShardAssignmentOf<T>],
            shard_index: u16,
        ) -> bool {
            let required = T::MinWorkersPerShard::get() as usize;
            if required == 0 {
                return false;
            }
            let mut cohort: Vec<T::AccountId> = Vec::with_capacity(required);
            for assignment in assignments
                .iter()
                .filter(|assignment| assignment.shard_index == shard_index)
            {
                if !cohort.contains(&assignment.worker_id) {
                    cohort.push(assignment.worker_id.clone());
                }
            }
            cohort.len() >= required
        }

        /// Whether the task still accepts new commitments. Existing
        /// aggregation/audit state-machine transitions remain available so
        /// work admitted before the completion request can drain.
        pub fn task_accepts_new_work(task_id: TaskId) -> bool {
            !TaskCompletionRequests::<T>::contains_key(task_id)
        }

        /// S8: reject a task whose declared round cost the configured bond
        /// cannot deter (docs/FLPOW_SECURITY.md S8).
        ///
        /// ```text
        /// P_audit · f_slash · MinWorkerBond  >  λ · C_round
        /// ```
        ///
        /// Everything on the left is a runtime constant and `C_round` is
        /// declared by the creator, so this is checkable at creation — and
        /// creation is the only honest place for it. Accepting a task the
        /// bond cannot secure means running a task where cheating is
        /// positive-EV *by construction*, and no amount of later auditing
        /// fixes that.
        ///
        /// The three constants MUST match their live counterparts
        /// (`FlPow::AuditProbability`, the rewards `AuditFailure` slash);
        /// the runtime asserts that in `economic_constants_match_the_live_
        /// parameters`, because silent drift here makes the check
        /// meaningless while still looking enforced.
        fn ensure_economically_deterred(expected_round_cost: u128) -> DispatchResult {
            if expected_round_cost == 0 {
                // Unpriced task: permitted only where genesis says so (the
                // storage value defaults to `Config::AllowUnpricedTasks` and
                // is overridable per chain via the genesis field).
                ensure!(Self::allow_unpriced(), Error::<T>::RoundCostRequired);
                return Ok(());
            }
            let bond: u128 = T::MinWorkerBond::get().saturated_into();
            let probability = u128::from(T::AuditProbabilityBps::get());
            let slash = u128::from(T::AuditFailureSlashBps::get());
            ensure!(
                probability <= 10_000 && slash <= 10_000,
                Error::<T>::InsufficientBondForRoundCost
            );
            let checked = || -> Option<(u128, u128)> {
                let deterrent = bond
                    .checked_mul(probability)?
                    .checked_mul(slash)?
                    .checked_mul(100)?;
                let cost = expected_round_cost.checked_mul(10_000)?;
                let reward = T::MaxRewardPerCommitment::get().checked_mul(10_000 - probability)?;
                let required = u128::from(T::EconomicSafetyMarginX100::get())
                    .checked_mul(cost.max(reward))?
                    .checked_mul(10_000)?;
                Some((deterrent, required))
            };
            let (deterrent, required) =
                checked().ok_or(Error::<T>::InsufficientBondForRoundCost)?;
            ensure!(
                deterrent >= required,
                Error::<T>::InsufficientBondForRoundCost
            );
            Ok(())
        }

        /// Collateral one commitment on `task_id` must earmark: the smallest K
        /// with `P * K >= lambda * max(C, (1 - P) * R)`, rounded up. Forfeiting
        /// K on its own FAIL or missing reveal makes full fabrication a
        /// negative-expectation move per commitment, independent of how many
        /// other commitments the same worker has outstanding. `None` means the
        /// task is unknown or the arithmetic would overflow (fail closed).
        pub fn commitment_collateral(task_id: TaskId) -> Option<BalanceOf<T>> {
            let task = Tasks::<T>::get(task_id)?;
            let probability = u128::from(T::AuditProbabilityBps::get());
            if probability == 0 || probability > 10_000 {
                return None;
            }
            let cost = task.expected_round_cost.checked_mul(10_000)?;
            let reward = T::MaxRewardPerCommitment::get().checked_mul(10_000 - probability)?;
            let numerator =
                u128::from(T::EconomicSafetyMarginX100::get()).checked_mul(cost.max(reward))?;
            let denominator = probability.checked_mul(100)?;
            let amount = numerator.checked_add(denominator - 1)? / denominator;
            Some(amount.saturated_into())
        }

        /// The `(data_root, n_records)` this worker had committed for `epoch`
        /// (S2 / S1 check 0), or `None` when it had committed nothing that
        /// covers that epoch.
        ///
        /// `None` means **unauditable**. It can reflect unavailable chain state,
        /// so an off-chain verifier must abstain (`INCONCLUSIVE`) rather than
        /// manufacture either PASS or worker FAIL.
        pub fn dataset_commitment_at(
            task_id: TaskId,
            who: &T::AccountId,
            epoch: u32,
        ) -> Option<([u8; 32], u32)> {
            WorkerDatasetCommitments::<T>::get(task_id, who)
                .and_then(|entry| entry.resolve_at(epoch))
        }

        fn ensure_root_or_task_creator(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            if ensure_root(origin.clone()).is_ok() {
                return Ok(());
            }
            let who = ensure_signed(origin)?;
            let creator = TaskCreators::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(who == creator, Error::<T>::NotTaskOwner);
            Ok(())
        }

        /// Draw up to `amount` from the task's reward escrow and resolve the
        /// creator's reserved funds into `beneficiary` (the rewards pallet's
        /// sovereign pot). Returns the amount actually transferred.
        ///
        /// `slash_reserved_named` yields a negative imbalance; resolving that
        /// exact imbalance into the beneficiary preserves total issuance. Only
        /// the amount the currency actually removed is deducted from the task
        /// ledger, so a partial reserve operation cannot create an unbacked
        /// reward claim.
        pub fn draw_task_reward(task_id: TaskId, beneficiary: &T::AccountId, amount: u128) -> u128 {
            if !T::RewardsActive::get() {
                return 0;
            }
            let Some(creator) = TaskCreators::<T>::get(task_id) else {
                return 0;
            };
            let escrow = TaskRewardEscrow::<T>::get(task_id);
            let requested: super::BalanceOf<T> = amount.saturated_into();
            let draw = requested.min(escrow);
            if draw.is_zero() {
                return 0;
            }
            let creator_total = CreatorRewardEscrowTotal::<T>::get(&creator);
            let named_reserve = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&TASK_RESERVE_ID, &creator);
            if creator_total < draw || named_reserve != creator_total {
                return 0;
            }
            let (imbalance, remainder) = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::slash_reserved_named(&TASK_RESERVE_ID, &creator, draw);
            let actual = draw.saturating_sub(remainder);
            <T::Currency as frame_support::traits::Currency<T::AccountId>>::resolve_creating(
                beneficiary,
                imbalance,
            );
            TaskRewardEscrow::<T>::insert(task_id, escrow.saturating_sub(actual));
            let remaining_creator_total = creator_total.saturating_sub(actual);
            if remaining_creator_total.is_zero() {
                CreatorRewardEscrowTotal::<T>::remove(&creator);
            } else {
                CreatorRewardEscrowTotal::<T>::insert(&creator, remaining_creator_total);
            }
            if !actual.is_zero() {
                Self::deposit_event(Event::TaskRewardDrawn {
                    task_id,
                    amount: actual,
                });
            }
            actual.saturated_into::<u128>()
        }

        /// Slash `bps` basis points of `who`'s remaining aggregator bond
        /// (`AGGREGATOR_RESERVE_ID` named reserve). Called by the aggregation
        /// pallet on proven leader misbehaviour (M4 challenge/attestation
        /// wiring — slash table in docs/AGGREGATOR_DECENTRALIZATION.md §3.3).
        /// Returns the amount actually slashed (zero for unbonded accounts).
        pub fn slash_aggregator_bond(who: &T::AccountId, bps: u32) -> super::BalanceOf<T> {
            let Some(bond) = AggregatorBonds::<T>::get(who) else {
                return Zero::zero();
            };
            let amount = sp_runtime::Perbill::from_rational(bps.min(10_000), 10_000u32) * bond;
            if amount.is_zero() {
                return Zero::zero();
            }
            let (_imbalance, remainder) = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::slash_reserved_named(&AGGREGATOR_RESERVE_ID, who, amount);
            let actual = amount.saturating_sub(remainder);
            let remaining = bond.saturating_sub(actual);
            AggregatorBonds::<T>::insert(who, remaining);
            Self::deposit_event(Event::AggregatorBondSlashed {
                account: who.clone(),
                amount: actual,
                remaining,
            });
            actual
        }

        /// Slash `bps` of a verifier's bond (P1: missed reveal, or a verdict
        /// overturned on challenge). Returns the amount actually slashed.
        ///
        /// Works while the verifier is still bonded OR waiting out its
        /// unbond — `unbond_verifier` deliberately keeps `VerifierBonds`
        /// until the claim precisely so this stays reachable.
        pub fn slash_verifier_bond(who: &T::AccountId, bps: u32) -> super::BalanceOf<T> {
            if VerifierBonds::<T>::get(who).is_none() {
                return Zero::zero();
            }
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&VERIFIER_RESERVE_ID, who);
            if reserved.is_zero() || bps == 0 {
                return Zero::zero();
            }
            let fraction = sp_runtime::Perbill::from_rational(bps.min(10_000), 10_000u32);
            let amount = fraction * reserved;
            if amount.is_zero() {
                return Zero::zero();
            }
            let (_imbalance, _remainder) =
                <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::slash_reserved_named(
                    &VERIFIER_RESERVE_ID,
                    who,
                    amount,
                );
            VerifierBonds::<T>::insert(who, reserved.saturating_sub(amount));
            // Spec 56 (ADR 0093): a slash can only take a verifier out of
            // the index, never put one in.
            if !Self::verifier_bond_is_sufficient(who) {
                Self::remove_from_verifier_fingerprint_index(who);
            }
            Self::deposit_event(Event::VerifierSlashed {
                account: who.clone(),
                amount,
            });
            amount
        }

        /// Slash `bps` of a worker's remaining `WORKER_RESERVE_ID` bond
        /// (spec 47). Returns the amount actually slashed (zero when the
        /// account holds no reserve or `bps` is zero — a miss must never be
        /// an error the audit close path would have to special-case).
        ///
        /// Called by fl-pow's `close_audit_vote` when an audit ends
        /// inconclusive because the audited worker never committed its
        /// `AuditRevealDigests` entry — a fact only the worker's own missing
        /// extrinsic explains inside a window that is provably closed on
        /// chain. Unlike the rewards-pallet stake slash there is no
        /// `WorkerBonds` ledger entry to keep in sync: the named reserve
        /// itself is the record, so this reads and burns it directly.
        ///
        /// Works while the bond is still reserved, whether the worker is
        /// registered or waiting out its unbond delay —
        /// `deregister_worker` keeps the reserve until
        /// `claim_unbonded_worker` precisely so this stays reachable, the
        /// same posture as [`Self::slash_verifier_bond`]. A chain running
        /// with a zero unbonding delay lets a worker release the bond before
        /// a late close; that is an accepted dev-only posture, identical to
        /// the existing audit-failure stake slash.
        pub fn slash_worker_bond(who: &T::AccountId, bps: u32) -> super::BalanceOf<T> {
            if bps == 0 {
                return Zero::zero();
            }
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&WORKER_RESERVE_ID, who);
            if reserved.is_zero() {
                return Zero::zero();
            }
            let fraction = sp_runtime::Perbill::from_rational(bps.min(10_000), 10_000u32);
            let amount = fraction * reserved;
            if amount.is_zero() {
                return Zero::zero();
            }
            let (_imbalance, remainder) =
                <T::Currency as frame_support::traits::NamedReservableCurrency<
                    T::AccountId,
                >>::slash_reserved_named(&WORKER_RESERVE_ID, who, amount);
            let actual = amount.saturating_sub(remainder);
            if !actual.is_zero() {
                Self::deposit_event(Event::WorkerBondSlashed {
                    account: who.clone(),
                    amount: actual,
                    remaining: reserved.saturating_sub(actual),
                });
            }
            actual
        }

        /// Update a worker's chain-maintained reliability score from an
        /// audit outcome (spec 23).
        ///
        /// `reliability_bps` was validated at registration and then thrown
        /// away — every worker sat at `InitialWorkerReliabilityBps` forever,
        /// so the "chain-maintained reliability" the rewards pallet folds
        /// into its worker-local payout quality factor was a constant and the scoring
        /// dimension was dead. An exponential moving average over audit
        /// verdicts (pass -> 10_000, fail -> 0, weight 1/8) makes it a real
        /// signal without letting a single verdict dominate.
        pub fn note_worker_audit(who: &T::AccountId, passed: bool) {
            let current = WorkerReliability::<T>::get(who)
                .or_else(|| WorkerCapabilities::<T>::get(who).map(|c| c.reliability_bps))
                .unwrap_or_else(|| T::InitialWorkerReliabilityBps::get().min(10_000));
            let target: u32 = if passed { 10_000 } else { 0 };
            let weighted = u32::from(current) * 7 + target;
            let updated = if passed {
                weighted.div_ceil(8)
            } else {
                weighted / 8
            }
            .min(10_000) as u16;
            WorkerReliability::<T>::insert(who, updated);
            WorkerCapabilities::<T>::mutate(who, |maybe| {
                if let Some(capability) = maybe {
                    capability.reliability_bps = updated;
                }
            });
        }

        /// Remove `who` from the ordered leader-election registry (30%-tier
        /// slashes evict — the account keeps its remaining reserved bond and
        /// `AggregatorBonds` record, but can no longer be elected leader).
        pub fn evict_aggregator(who: &T::AccountId) {
            let mut removed = false;
            AggregatorList::<T>::mutate(|list| {
                if let Some(index) = list.iter().position(|account| account == who) {
                    list.remove(index);
                    removed = true;
                }
            });
            if removed {
                EvictedAggregators::<T>::insert(who, frame_system::Pallet::<T>::block_number());
                Self::deposit_event(Event::AggregatorEvicted {
                    account: who.clone(),
                });
            }
        }

        fn active_worker_capabilities() -> Vec<WorkerCapabilityOf<T>> {
            ActiveWorkers::<T>::get()
                .into_iter()
                .filter_map(|worker_id| {
                    WorkerCapabilities::<T>::get(&worker_id).filter(|worker| worker.active)
                })
                .collect()
        }

        /// ADR 0050: pair each worker with its declared runtime fingerprints.
        fn with_runtime_fingerprints(
            workers: Vec<WorkerCapabilityOf<T>>,
        ) -> Vec<(WorkerCapabilityOf<T>, super::RuntimeFingerprints)> {
            workers
                .into_iter()
                .map(|worker| {
                    let declared = WorkerRuntimeFingerprints::<T>::get(&worker.worker_id);
                    (worker, declared)
                })
                .collect()
        }

        /// ADR 0050: the workers `task_id` may be scheduled on. Pins the
        /// task's audit policy as a side effect (see
        /// [`super::TaskRuntimeFingerprint`]). `None` means the task's policy
        /// cannot be read and the task must stay Pending.
        fn workers_for_task(
            task_id: TaskId,
            workers: Vec<(WorkerCapabilityOf<T>, super::RuntimeFingerprints)>,
        ) -> Option<Vec<WorkerCapabilityOf<T>>> {
            match <T::TaskRuntimeFingerprint as super::TaskRuntimeFingerprint>::pin_task_runtime_fingerprint(task_id) {
                super::TaskRuntimeRequirement::Unrestricted => {
                    Some(workers.into_iter().map(|(worker, _)| worker).collect())
                }
                super::TaskRuntimeRequirement::Fingerprint(fingerprint) => Some(
                    workers
                        .into_iter()
                        .filter(|(_, declared)| declared.contains(&fingerprint))
                        .map(|(worker, _)| worker)
                        .collect(),
                ),
                super::TaskRuntimeRequirement::Unresolvable => None,
            }
        }

        /// ADR 0050: extra weight of the fingerprint filter on top of the
        /// benchmarked assignment weight: one fingerprint read per active
        /// worker (read once per call), plus, for each of `tasks` tasks, the
        /// policy resolution and pin (3 reads, 1 write).
        pub(crate) fn runtime_fingerprint_filter_weight(tasks: u32) -> Weight {
            let tasks = u64::from(tasks);
            T::DbWeight::get().reads_writes(
                u64::from(T::MaxActiveWorkers::get()).saturating_add(tasks.saturating_mul(3)),
                tasks,
            )
        }

        /// ADR 0050: whether `who` is a pooled verifier that declared
        /// `fingerprint`. fl-pow uses this to filter audit committees.
        pub fn verifier_declares_fingerprint(who: &T::AccountId, fingerprint: &[u8; 32]) -> bool {
            Self::verifier_bond_is_sufficient(who)
                && !PendingVerifierUnbonds::<T>::contains_key(who)
                && VerifierRuntimeFingerprints::<T>::get(who).contains(fingerprint)
        }

        /// Spec 56 (ADR 0093): verifiers eligible to replay under
        /// `fingerprint`, in [`VerifierList`] order. Equal to
        /// [`Self::scan_eligible_verifiers`], read in one storage access.
        pub fn eligible_verifiers(fingerprint: &[u8; 32]) -> Vec<T::AccountId> {
            VerifiersByFingerprint::<T>::get(fingerprint)
                .map(BoundedVec::into_inner)
                .unwrap_or_default()
        }

        /// The definition [`VerifiersByFingerprint`] caches: every verifier in
        /// [`VerifierList`] order that [`Self::verifier_declares_fingerprint`].
        /// Reads four items per pooled verifier; kept as the reference the
        /// index is tested against.
        pub fn scan_eligible_verifiers(fingerprint: &[u8; 32]) -> Vec<T::AccountId> {
            VerifierList::<T>::get()
                .into_inner()
                .into_iter()
                .filter(|account| Self::verifier_declares_fingerprint(account, fingerprint))
                .collect()
        }

        /// Recompute where `who` belongs in the index after any change to its
        /// list membership, bond, pending unbond or declared fingerprints.
        /// `previous` is the fingerprint set `who` declared before the
        /// change, so entries it has to leave are found without a scan.
        pub fn refresh_verifier_fingerprint_index(
            who: &T::AccountId,
            previous: &super::RuntimeFingerprints,
        ) -> DispatchResult {
            let current = VerifierRuntimeFingerprints::<T>::get(who);
            let list = VerifierList::<T>::get();
            let rank = list.iter().position(|entry| entry == who);
            let eligible = rank.is_some()
                && Self::verifier_bond_is_sufficient(who)
                && !PendingVerifierUnbonds::<T>::contains_key(who);
            let mut keys: Vec<[u8; 32]> = previous.iter().chain(current.iter()).copied().collect();
            keys.sort_unstable();
            keys.dedup();
            for key in keys {
                let belongs = eligible && current.contains(&key);
                let mut members = VerifiersByFingerprint::<T>::get(key).unwrap_or_default();
                let present = members.iter().position(|entry| entry == who);
                if present.is_some() == belongs {
                    continue;
                }
                if let Some(index) = present {
                    members.remove(index);
                } else if let Some(rank) = rank {
                    // Keep `VerifierList` order. Every member is in the list,
                    // so the entry never outgrows it.
                    let at = members
                        .iter()
                        .position(|entry| {
                            list.iter()
                                .position(|listed| listed == entry)
                                .is_none_or(|other| other > rank)
                        })
                        .unwrap_or(members.len());
                    // An impossible overflow signals a stale or inconsistent
                    // entry. Abort the entire dispatch, including prior keys,
                    // instead of silently publishing a partial declaration.
                    members
                        .try_insert(at, who.clone())
                        .map_err(|_| Error::<T>::TooManyVerifiers)?;
                }
                if members.is_empty() {
                    VerifiersByFingerprint::<T>::remove(key);
                } else {
                    VerifiersByFingerprint::<T>::insert(key, members);
                }
            }
            Ok(())
        }

        /// Take `who` out of every entry it declared. Used by
        /// [`Self::slash_verifier_bond`] once the bond falls below the
        /// minimum; reads one entry per declared fingerprint.
        pub fn remove_from_verifier_fingerprint_index(who: &T::AccountId) {
            for key in VerifierRuntimeFingerprints::<T>::get(who) {
                VerifiersByFingerprint::<T>::mutate_exists(key, |entry| {
                    if let Some(members) = entry {
                        members.retain(|member| member != who);
                        if members.is_empty() {
                            *entry = None;
                        }
                    }
                });
            }
        }

        /// Build [`VerifiersByFingerprint`] from the registry, replacing any
        /// existing entries. Runs once at the spec 56 upgrade; a later
        /// upgrade that changes `MinVerifierBond` must clear
        /// [`VerifierFingerprintIndexBuilt`] so it runs again.
        pub fn rebuild_verifier_fingerprint_index() -> Weight {
            let cleared = VerifiersByFingerprint::<T>::clear(u32::MAX, None);
            let list = VerifierList::<T>::get();
            let mut entries: sp_std::collections::btree_map::BTreeMap<[u8; 32], Vec<T::AccountId>> =
                Default::default();
            for who in list.iter() {
                if !Self::verifier_bond_is_sufficient(who)
                    || PendingVerifierUnbonds::<T>::contains_key(who)
                {
                    continue;
                }
                for key in VerifierRuntimeFingerprints::<T>::get(who) {
                    let members = entries.entry(key).or_default();
                    if !members.contains(who) {
                        members.push(who.clone());
                    }
                }
            }
            let written = entries.len() as u64;
            for (key, members) in entries {
                VerifiersByFingerprint::<T>::insert(key, BoundedVec::truncate_from(members));
            }
            VerifierFingerprintIndexBuilt::<T>::put(true);
            let verifiers = list.len() as u64;
            T::DbWeight::get().reads_writes(
                1u64.saturating_add(verifiers.saturating_mul(4))
                    .saturating_add(u64::from(cleared.loops)),
                written
                    .saturating_add(u64::from(cleared.unique))
                    .saturating_add(1),
            )
        }

        pub fn worker_bond_is_sufficient(who: &T::AccountId) -> bool {
            <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserved_balance_named(
                &WORKER_RESERVE_ID, who,
            ) >= T::MinWorkerBond::get()
        }

        pub fn verifier_bond_is_sufficient(who: &T::AccountId) -> bool {
            VerifierBonds::<T>::contains_key(who)
                && <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserved_balance_named(
                    &VERIFIER_RESERVE_ID, who,
                ) >= T::MinVerifierBond::get()
        }

        fn validate_runtime_fingerprints(
            fingerprints: &super::RuntimeFingerprints,
        ) -> DispatchResult {
            for (index, fingerprint) in fingerprints.iter().enumerate() {
                ensure!(
                    fingerprint.iter().any(|byte| *byte != 0),
                    Error::<T>::InvalidRuntimeFingerprint
                );
                ensure!(
                    !fingerprints[..index].contains(fingerprint),
                    Error::<T>::DuplicateRuntimeFingerprint
                );
            }
            Ok(())
        }

        fn remove_pending_task(epoch: u32, task_id: TaskId) {
            PendingTasksByEpoch::<T>::mutate(epoch, |pending| {
                if let Some(index) = pending.iter().position(|pending_id| *pending_id == task_id) {
                    pending.remove(index);
                }
            });
        }

        fn validate_verification_profile(
            profile: VerificationProfile,
            sketch_config: Option<&SketchConfig>,
        ) -> DispatchResult {
            match profile {
                VerificationProfile::V1Norm => {
                    ensure!(T::AllowV1Tasks::get(), Error::<T>::V1TaskNotAllowed);
                    ensure!(sketch_config.is_none(), Error::<T>::SketchConfigUnexpected);
                }
                VerificationProfile::V2Sketch => {
                    let config = sketch_config.ok_or(Error::<T>::SketchConfigMissing)?;
                    ensure!(
                        config.quantization_bits > 0
                            && config.max_l2_norm_quantized > 0
                            && config.sketch_dim > 0
                            && config.opened_coords_per_round > 0
                            && config.min_worker_stake > 0
                            && config.params_id.iter().any(|byte| *byte != 0),
                        Error::<T>::InvalidSketchConfig
                    );
                    // M3 admission bounds: reject weak sketch parameters per
                    // the documented miss-probability formula
                    // P_miss(f) <= (1 - f)^min(sketch_dim, vector_len)
                    // (docs/V2_DESIGN.md "Sketch parameter admission"). The
                    // opening budget must cover the sketch audit, and the
                    // dim must fit the on-chain per-opening bound.
                    ensure!(
                        config.sketch_dim >= crate::types::MIN_V2_SKETCH_DIM
                            && config.sketch_dim <= crate::types::MAX_V2_SKETCH_DIM
                            && config.opened_coords_per_round >= config.sketch_dim
                            && config.opened_coords_per_round <= crate::types::MAX_V2_OPENED_COORDS,
                        Error::<T>::InvalidSketchConfig
                    );
                }
            }
            Ok(())
        }

        /// Advance an assigned task to its next epoch (next training round).
        ///
        /// Gating (e.g. "the current epoch produced verified commitments") is
        /// the caller's responsibility — the fl-pow pallet exposes the
        /// permissionless `advance_task_epoch` extrinsic that checks its
        /// verified-commitment records before calling this, and the
        /// aggregation pallet calls this only after the all-shards epoch
        /// barrier completes.
        pub fn advance_task_epoch_unchecked(task_id: TaskId) -> Result<u32, DispatchError> {
            let finished_epoch = Tasks::<T>::get(task_id)
                .ok_or(Error::<T>::TaskNotFound)?
                .epoch;
            let epoch = Tasks::<T>::try_mutate(task_id, |task| -> Result<u32, DispatchError> {
                let task = task.as_mut().ok_or(Error::<T>::TaskNotFound)?;
                ensure!(
                    task.status == TaskStatus::Assigned,
                    Error::<T>::TaskNotAssignable
                );
                task.epoch = task.epoch.checked_add(1).ok_or(Error::<T>::EpochOverflow)?;
                Ok(task.epoch)
            })?;
            // spec 46: stamp the NEW epoch's start — the empty-epoch skip's
            // grace window measures from here.
            TaskEpochStartedAt::<T>::insert(task_id, frame_system::Pallet::<T>::block_number());
            Self::deposit_event(Event::TaskEpochAdvanced { task_id, epoch });
            T::TaskEpochObserver::on_task_epoch_advanced(task_id, finished_epoch);
            Ok(epoch)
        }

        pub fn auto_assign_pending_tasks(epoch: u32) {
            Self::auto_assign_pending_tasks_bounded(epoch, EPOCH_OBSERVER_TASK_LIMIT);
            // MED-8: the observer processes at most `EPOCH_OBSERVER_TASK_LIMIT`
            // tasks per epoch transition to keep block-init work bounded. When
            // the current epoch's index is already drained, fall back to the
            // previous epoch's still-pending backlog so a lagging epoch cannot
            // stall forever.
            if epoch > 0 && PendingTasksByEpoch::<T>::get(epoch).is_empty() {
                Self::auto_assign_pending_tasks_bounded(
                    epoch.saturating_sub(1),
                    EPOCH_OBSERVER_TASK_LIMIT,
                );
            }
        }

        fn assignment_page_size(requested: u32) -> u32 {
            requested.max(1).min(T::MaxTasksPerAssignmentCall::get())
        }

        pub(crate) fn assignment_page_weight(requested: u32) -> Weight {
            let tasks = Self::assignment_page_size(requested);
            T::WeightInfo::auto_assign_epoch_tasks(tasks, T::MaxAssignmentsPerTask::get())
                .saturating_add(Self::runtime_fingerprint_filter_weight(tasks))
        }

        pub fn auto_assign_pending_tasks_bounded(epoch: u32, max_tasks: u32) -> u32 {
            let mut queue = PendingTasksByEpoch::<T>::get(epoch).into_inner();
            let limit = (Self::assignment_page_size(max_tasks) as usize).min(queue.len());
            if limit == 0 {
                return 0;
            }
            let workers = Self::active_worker_capabilities();

            if workers.is_empty() {
                return 0;
            }
            // ADR 0050: read every worker's declared fingerprints once; each
            // task below filters this in memory.
            let workers = Self::with_runtime_fingerprints(workers);

            // Move this page behind untouched work. Completed or stale IDs
            // are removed below. Blocked tasks keep their relative FIFO order
            // and cannot monopolize the prefix on every subsequent crank.
            let task_ids = queue[..limit].to_vec();
            queue.rotate_left(limit);
            PendingTasksByEpoch::<T>::insert(
                epoch,
                BoundedVec::<TaskId, T::MaxPendingTasksPerEpoch>::truncate_from(queue),
            );
            let mut tasks_assigned = 0u32;

            for task_id in task_ids {
                let Some(mut task) = Tasks::<T>::get(task_id) else {
                    Self::remove_pending_task(epoch, task_id);
                    continue;
                };
                if task.status != TaskStatus::Pending {
                    Self::remove_pending_task(epoch, task_id);
                    continue;
                }

                let Some(expected_assignments) =
                    u32::from(task.model.num_shards).checked_mul(T::MinWorkersPerShard::get())
                else {
                    Self::remove_pending_task(epoch, task_id);
                    Self::deposit_event(Event::TaskAssignmentFailed { task_id });
                    continue;
                };
                let Some(eligible) = Self::workers_for_task(task_id, workers.clone()) else {
                    // Policy unreadable: leave the task Pending.
                    continue;
                };
                let Some(assignments) =
                    assign_shards(&task, &eligible, T::MinWorkersPerShard::get())
                else {
                    // No complete distinct-worker matching exists. Leave the
                    // task Pending so a later capacity/worker change can make
                    // it schedulable; never store a partial cohort.
                    continue;
                };
                if assignments.len() as u32 != expected_assignments {
                    // Codex P2: not every model shard could be placed (every
                    // remaining worker is at its concurrency cap). Leave the
                    // task Pending so it can be retried once capacity frees up
                    // rather than running with shards that can never commit.
                    continue;
                }

                let bounded =
                    match BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::try_from(
                        assignments,
                    ) {
                        Ok(bounded) => bounded,
                        Err(_) => {
                            // Cannot happen while `num_shards *
                            // MinWorkersPerShard <= MaxAssignmentsPerTask`, but
                            // if it does, drop the task from the index so it is
                            // not retried forever (LOW-10).
                            Self::remove_pending_task(epoch, task_id);
                            Self::deposit_event(Event::TaskAssignmentFailed { task_id });
                            continue;
                        }
                    };

                task.status = TaskStatus::Assigned;
                Tasks::<T>::insert(task_id, task);
                // spec 46: the first training epoch's grace window starts
                // at assignment — the moment workers can act on it.
                TaskEpochStartedAt::<T>::insert(task_id, frame_system::Pallet::<T>::block_number());
                let num_assignments = bounded.len() as u32;
                TaskAssignments::<T>::insert(task_id, bounded);
                Self::remove_pending_task(epoch, task_id);
                tasks_assigned = tasks_assigned.saturating_add(1);

                Self::deposit_event(Event::TaskAssigned {
                    task_id,
                    num_assignments,
                });
            }

            Self::deposit_event(Event::EpochTasksAutoAssigned {
                epoch,
                tasks_assigned,
            });

            tasks_assigned
        }
    }
}

/// Observes a task training epoch advancing; the DPoS observer receives a
/// session index and must not be mistaken for `task.epoch`.
pub trait TaskEpochObserver {
    fn on_task_epoch_advanced(_task_id: TaskId, _finished_epoch: u32) {}
}

impl TaskEpochObserver for () {}

/// Implement `EpochObserver` for the task-registry pallet.
/// On new epoch, auto-assign any pending tasks to available workers.
impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(epoch: u32) {
        // Record the latest observed epoch so permissionless auto-assignment
        // can be gated to the current/past window (LOW-11).
        pallet::CurrentEpoch::<T>::put(epoch);
        use frame_support::traits::Get;
        // A session can run one matching pass for this epoch and another
        // for the preceding backlog. Meter the observer independently of
        // the DPoS election and the ordinary assignment extrinsic.
        let current = pallet::PendingTasksByEpoch::<T>::decode_len(epoch).unwrap_or_default();
        let previous = epoch > 0
            && pallet::PendingTasksByEpoch::<T>::decode_len(epoch - 1).unwrap_or_default() > 0;
        let passes = u64::from(current > 0) + u64::from(previous && current <= 1);
        frame_system::Pallet::<T>::register_extra_weight_unchecked(
            T::DbWeight::get().reads_writes(5, 1).saturating_add(
                pallet::Pallet::<T>::assignment_page_weight(1).saturating_mul(passes),
            ),
            frame_support::dispatch::DispatchClass::Mandatory,
        );
        pallet::Pallet::<T>::auto_assign_pending_tasks(epoch);
    }
}
