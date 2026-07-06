#![cfg_attr(not(feature = "std"), no_std)]

mod scheduler;

#[cfg(test)]
mod tests;

mod types;

use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::BoundedVec;
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

pub use pallet::*;
pub use scheduler::{assign_shards, worker_score};
pub use types::{
    ModelHash, ModelSpec, ModelSpecData, RoundRecordData, ShardAssignment, ShardAssignmentData,
    SketchConfig, TaskId, TaskStatus, TrainingTask, TrainingTaskData, VerificationProfile,
    WorkerCapability, WorkerCapabilityData,
};

pub type ModelNameOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxModelNameLen>;
pub type CrtPrimesOf<T> = BoundedVec<u64, <T as pallet::Config>::MaxCrtPrimes>;
pub type CheckpointCidOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxCheckpointCidLen>;
pub type RoundRecordOf<T> = RoundRecordData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
    CheckpointCidOf<T>,
>;
pub type TrainingTaskOf<T> = TrainingTaskData<ModelNameOf<T>, CrtPrimesOf<T>>;
pub type WorkerCapabilityOf<T> = WorkerCapabilityData<<T as frame_system::Config>::AccountId>;
pub type ShardAssignmentOf<T> = ShardAssignmentData<<T as frame_system::Config>::AccountId>;

/// Named-reserve identifier for the worker registration bond. The rewards pallet
/// slashes this same named reserve, so a caught worker actually loses stake.
pub const WORKER_RESERVE_ID: [u8; 8] = *b"flworker";

/// Named-reserve identifier for the aggregator bond (Phase A of
/// docs/AGGREGATOR_DECENTRALIZATION.md). Round records may only be posted by
/// accounts holding this bond, which future phases slash on proven
/// misbehaviour (wrong aggregate, censorship, withholding).
pub const AGGREGATOR_RESERVE_ID: [u8; 8] = *b"flaggreg";

/// Balance type of the pallet's staking currency.
pub type BalanceOf<T> = <<T as pallet::Config>::Currency as frame_support::traits::Currency<
    <T as frame_system::Config>::AccountId,
>>::Balance;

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
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_std::vec::Vec;

    use super::{
        AGGREGATOR_RESERVE_ID, CheckpointCidOf, CreateTaskParams, CrtPrimesOf, ModelHash,
        ModelNameOf, ModelSpecData, RoundRecordData, RoundRecordOf, ShardAssignmentOf,
        SketchConfig, TaskId, TaskStatus, TrainingTaskOf, VerificationProfile, WORKER_RESERVE_ID,
        WorkerCapabilityOf, assign_shards,
    };

    const EPOCH_OBSERVER_TASK_LIMIT: u32 = 1;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxModelNameLen: Get<u32>;

        #[pallet::constant]
        type MaxCrtPrimes: Get<u32>;

        #[pallet::constant]
        type MaxAssignmentsPerTask: Get<u32>;

        /// Initial scheduler reliability assigned to newly registered workers.
        ///
        /// Workers may report hardware capacity, but reliability must come from
        /// chain-maintained reputation rather than an untrusted signup claim.
        #[pallet::constant]
        type InitialWorkerReliabilityBps: Get<u16>;

        /// Permit V1 norm-only tasks.
        ///
        /// Production runtimes should set this to `false`; local/demo tests can
        /// enable it for backwards-compatible VSS-only flows.
        #[pallet::constant]
        type AllowV1Tasks: Get<bool>;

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

        /// Bond an aggregator must reserve before it may post round records.
        /// Reserved under [`AGGREGATOR_RESERVE_ID`]; future phases slash it on
        /// proven wrong aggregates / censorship (Phase C of
        /// docs/AGGREGATOR_DECENTRALIZATION.md).
        #[pallet::constant]
        type MinAggregatorBond: Get<super::BalanceOf<Self>>;

        /// Maximum length of a round record's checkpoint content id.
        #[pallet::constant]
        type MaxCheckpointCidLen: Get<u32>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn next_task_id)]
    pub type NextTaskId<T: Config> = StorageValue<_, TaskId, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn tasks)]
    pub type Tasks<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, TrainingTaskOf<T>>;

    #[pallet::storage]
    #[pallet::getter(fn worker_capabilities)]
    pub type WorkerCapabilities<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, WorkerCapabilityOf<T>>;

    /// Bounded active worker index used by epoch hooks and root batch assignment.
    #[pallet::storage]
    #[pallet::getter(fn active_workers)]
    pub type ActiveWorkers<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxAssignmentsPerTask>, ValueQuery>;

    /// Bounded task index by target epoch. Epoch hooks read only this prefix.
    #[pallet::storage]
    #[pallet::getter(fn pending_tasks_by_epoch)]
    pub type PendingTasksByEpoch<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u32,
        BoundedVec<TaskId, T::MaxAssignmentsPerTask>,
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

    /// Tracks which tasks were auto-assigned during each epoch transition.
    /// Maps epoch number to a list of (task_id, worker_id, shard_index).
    #[pallet::storage]
    #[pallet::getter(fn epoch_assignments)]
    pub type EpochAssignments<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u32,
        BoundedVec<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>,
        ValueQuery,
    >;

    /// Aggregators that have reserved the [`AGGREGATOR_RESERVE_ID`] bond and
    /// may therefore post round records. Value is the reserved amount.
    #[pallet::storage]
    #[pallet::getter(fn aggregator_bonds)]
    pub type AggregatorBonds<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, super::BalanceOf<T>>;

    /// One anchored aggregation round per (task, epoch): the bonded
    /// aggregator's accountable claim of participants, transcript, aggregate
    /// sketch and checkpoint (Phase A of docs/AGGREGATOR_DECENTRALIZATION.md).
    #[pallet::storage]
    #[pallet::getter(fn round_records)]
    pub type RoundRecords<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, u32, RoundRecordOf<T>>;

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
        },
        TaskEpochAdvanced {
            task_id: TaskId,
            epoch: u32,
        },
        TaskAssigned {
            task_id: TaskId,
            num_assignments: u32,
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
        RoundRecorded {
            task_id: TaskId,
            epoch: u32,
            aggregator: T::AccountId,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        InvalidReliability,
        InvalidShardCapacity,
        InvalidShardCount,
        TaskNotFound,
        NoWorkersRegistered,
        TooManyAssignments,
        TooManyActiveWorkers,
        TooManyPendingTasks,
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
        /// The task epoch counter would overflow.
        EpochOverflow,
        /// Round records may only be posted by bonded aggregators.
        AggregatorNotBonded,
        /// The account is already bonded as an aggregator.
        AggregatorAlreadyBonded,
        /// A round record already exists for this (task, epoch).
        RoundAlreadyRecorded,
        /// The checkpoint content id exceeds MaxCheckpointCidLen.
        CheckpointCidTooLong,
        /// Round records may only target the task's current or past epochs.
        RoundEpochInFuture,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn register_worker(
            origin: OriginFor<T>,
            gpu_memory_gb: u16,
            bandwidth_mbps: u32,
            reliability_bps: u16,
            max_concurrent_shards: u16,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(reliability_bps <= 10_000, Error::<T>::InvalidReliability);
            ensure!(max_concurrent_shards > 0, Error::<T>::InvalidShardCapacity);

            // Reserve the registration bond (idempotent: only on first
            // registration, when no capabilities record exists yet).
            if !WorkerCapabilities::<T>::contains_key(&who) {
                <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                    &WORKER_RESERVE_ID,
                    &who,
                    T::MinWorkerBond::get(),
                )
                .map_err(|_| Error::<T>::InsufficientBond)?;
            }

            ActiveWorkers::<T>::try_mutate(|workers| -> DispatchResult {
                if !workers.contains(&who) {
                    workers
                        .try_push(who.clone())
                        .map_err(|_| Error::<T>::TooManyActiveWorkers)?;
                }
                Ok(())
            })?;

            let reliability_bps = T::InitialWorkerReliabilityBps::get().min(10_000);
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
        #[pallet::weight(Weight::from_parts(5_000, 0))]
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

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn create_task(
            origin: OriginFor<T>,
            params: CreateTaskParams<ModelNameOf<T>, CrtPrimesOf<T>>,
        ) -> DispatchResult {
            ensure_root(origin)?;
            ensure!(params.num_shards > 0, Error::<T>::InvalidShardCount);
            ensure!(
                params.num_shards as u32 <= T::MaxAssignmentsPerTask::get(),
                Error::<T>::TooManyAssignments
            );
            ensure!(
                params.num_shards as usize == params.crt_primes.len(),
                Error::<T>::CrtPrimeCountMismatch
            );
            Self::validate_verification_profile(
                params.verification_profile,
                params.sketch_config.as_ref(),
            )?;

            let task_id = NextTaskId::<T>::get();
            PendingTasksByEpoch::<T>::try_mutate(params.epoch, |pending| -> DispatchResult {
                pending
                    .try_push(task_id)
                    .map_err(|_| Error::<T>::TooManyPendingTasks)?;
                Ok(())
            })?;
            NextTaskId::<T>::put(task_id.saturating_add(1));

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
            };

            Tasks::<T>::insert(task_id, task);
            Self::deposit_event(Event::TaskCreated {
                task_id,
                num_shards: params.num_shards,
            });
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(30_000, 0))]
        pub fn assign_task(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_root(origin)?;

            let mut task = Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status != TaskStatus::Completed,
                Error::<T>::TaskAlreadyCompleted
            );

            let workers = Self::active_worker_capabilities();
            ensure!(!workers.is_empty(), Error::<T>::NoWorkersRegistered);

            let assignments = assign_shards(&task, &workers);
            let assignments =
                BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::try_from(assignments)
                    .map_err(|_| Error::<T>::TooManyAssignments)?;

            task.status = TaskStatus::Assigned;
            let task_epoch = task.epoch;
            Tasks::<T>::insert(task_id, task);
            let num_assignments = assignments.len() as u32;
            TaskAssignments::<T>::insert(task_id, assignments);
            Self::remove_pending_task(task_epoch, task_id);
            Self::deposit_event(Event::TaskAssigned {
                task_id,
                num_assignments,
            });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn complete_task(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_root(origin)?;

            Tasks::<T>::try_mutate(task_id, |task| -> DispatchResult {
                let task = task.as_mut().ok_or(Error::<T>::TaskNotFound)?;
                Self::remove_pending_task(task.epoch, task_id);
                task.status = TaskStatus::Completed;
                Ok(())
            })?;

            Self::deposit_event(Event::TaskCompleted { task_id });
            Ok(())
        }

        #[pallet::call_index(5)]
        #[pallet::weight(
            Weight::from_parts(30_000, 0)
                .saturating_mul(u64::from((*max_tasks).min(T::MaxAssignmentsPerTask::get()).max(1)))
        )]
        pub fn auto_assign_epoch_tasks(
            origin: OriginFor<T>,
            epoch: u32,
            max_tasks: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::auto_assign_pending_tasks_bounded(epoch, max_tasks);
            Ok(())
        }

        /// Deregister the caller and return any remaining registration bond.
        ///
        /// NOTE: this unreserves immediately. Production deployments should gate
        /// deregistration behind an unbonding delay and a "no pending audits"
        /// check so a worker cannot dodge a pending slash by unbonding first;
        /// that cooldown is future operational work. The bond that remains here
        /// is whatever the rewards pallet has not already slashed.
        #[pallet::call_index(6)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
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
            WorkerCapabilities::<T>::remove(&who);
            let reserved = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::reserved_balance_named(&WORKER_RESERVE_ID, &who);
            let _ = <T::Currency as frame_support::traits::NamedReservableCurrency<
                T::AccountId,
            >>::unreserve_named(&WORKER_RESERVE_ID, &who, reserved);

            Self::deposit_event(Event::WorkerDeregistered { account: who });
            Ok(())
        }

        /// Reserve the aggregator bond, enabling this account to post round
        /// records (Phase A of docs/AGGREGATOR_DECENTRALIZATION.md).
        #[pallet::call_index(7)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn bond_aggregator(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                !AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::AggregatorAlreadyBonded
            );
            let bond = T::MinAggregatorBond::get();
            <T::Currency as frame_support::traits::NamedReservableCurrency<T::AccountId>>::reserve_named(
                &AGGREGATOR_RESERVE_ID,
                &who,
                bond,
            )
            .map_err(|_| Error::<T>::InsufficientBond)?;
            AggregatorBonds::<T>::insert(&who, bond);
            Self::deposit_event(Event::AggregatorBonded { account: who, bond });
            Ok(())
        }

        /// Anchor one aggregation round on-chain: the bonded aggregator's
        /// accountable claim of the participant set, transcript, aggregate
        /// sketch and global-model checkpoint. Exactly one record per
        /// (task, epoch); the bond backs the claim in future phases.
        #[pallet::call_index(8)]
        #[pallet::weight(Weight::from_parts(30_000, 0))]
        pub fn record_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            epoch: u32,
            participant_set_hash: ModelHash,
            transcript_hash: ModelHash,
            aggregate_sketch_hash: ModelHash,
            checkpoint_cid: Vec<u8>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                AggregatorBonds::<T>::contains_key(&who),
                Error::<T>::AggregatorNotBonded
            );
            let task = Tasks::<T>::get(task_id).ok_or(Error::<T>::TaskNotFound)?;
            ensure!(epoch <= task.epoch, Error::<T>::RoundEpochInFuture);
            ensure!(
                !RoundRecords::<T>::contains_key(task_id, epoch),
                Error::<T>::RoundAlreadyRecorded
            );
            let cid: CheckpointCidOf<T> = checkpoint_cid
                .try_into()
                .map_err(|_| Error::<T>::CheckpointCidTooLong)?;
            RoundRecords::<T>::insert(
                task_id,
                epoch,
                RoundRecordData {
                    aggregator: who.clone(),
                    participant_set_hash,
                    transcript_hash,
                    aggregate_sketch_hash,
                    checkpoint_cid: cid,
                    submitted_at: <frame_system::Pallet<T>>::block_number(),
                },
            );
            Self::deposit_event(Event::RoundRecorded {
                task_id,
                epoch,
                aggregator: who,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        pub fn assignments_for(
            task_id: TaskId,
        ) -> BoundedVec<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask> {
            TaskAssignments::<T>::get(task_id)
        }

        fn active_worker_capabilities() -> Vec<WorkerCapabilityOf<T>> {
            ActiveWorkers::<T>::get()
                .into_iter()
                .filter_map(|worker_id| {
                    WorkerCapabilities::<T>::get(&worker_id).filter(|worker| worker.active)
                })
                .collect()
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
                }
            }
            Ok(())
        }

        /// Auto-assign a bounded number of pending tasks for one epoch.
        ///
        /// The epoch observer calls this with a very small limit so block
        /// initialization never scans all tasks or all workers. Root callers can
        /// advance large epochs over multiple explicit batches.
        /// Advance an assigned task to its next epoch (next training round).
        ///
        /// Gating (e.g. "the current epoch produced verified commitments") is
        /// the caller's responsibility — the fl-pow pallet exposes the
        /// permissionless `advance_task_epoch` extrinsic that checks its
        /// verified-commitment records before calling this.
        pub fn advance_task_epoch_unchecked(task_id: TaskId) -> Result<u32, DispatchError> {
            let epoch = Tasks::<T>::try_mutate(task_id, |task| -> Result<u32, DispatchError> {
                let task = task.as_mut().ok_or(Error::<T>::TaskNotFound)?;
                ensure!(
                    task.status == TaskStatus::Assigned,
                    Error::<T>::TaskNotAssignable
                );
                task.epoch = task.epoch.checked_add(1).ok_or(Error::<T>::EpochOverflow)?;
                Ok(task.epoch)
            })?;
            Self::deposit_event(Event::TaskEpochAdvanced { task_id, epoch });
            Ok(epoch)
        }

        pub fn auto_assign_pending_tasks(epoch: u32) {
            Self::auto_assign_pending_tasks_bounded(epoch, EPOCH_OBSERVER_TASK_LIMIT);
        }

        pub fn auto_assign_pending_tasks_bounded(epoch: u32, max_tasks: u32) -> u32 {
            let workers = Self::active_worker_capabilities();

            if workers.is_empty() {
                return 0;
            }

            let limit = max_tasks.min(T::MaxAssignmentsPerTask::get()).max(1) as usize;
            let mut tasks_assigned = 0u32;
            let task_ids: Vec<TaskId> = PendingTasksByEpoch::<T>::get(epoch)
                .into_iter()
                .take(limit)
                .collect();

            for task_id in task_ids {
                let Some(mut task) = Tasks::<T>::get(task_id) else {
                    Self::remove_pending_task(epoch, task_id);
                    continue;
                };
                if task.status != TaskStatus::Pending {
                    Self::remove_pending_task(epoch, task_id);
                    continue;
                }

                let assignments = assign_shards(&task, &workers);
                if let Ok(bounded) =
                    BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::try_from(
                        assignments.clone(),
                    )
                {
                    task.status = TaskStatus::Assigned;
                    Tasks::<T>::insert(task_id, task);
                    let num_assignments = bounded.len() as u32;
                    TaskAssignments::<T>::insert(task_id, bounded);
                    EpochAssignments::<T>::mutate(epoch, |epoch_assignments| {
                        for assignment in assignments {
                            if epoch_assignments.try_push(assignment).is_err() {
                                break;
                            }
                        }
                    });
                    Self::remove_pending_task(epoch, task_id);
                    tasks_assigned = tasks_assigned.saturating_add(1);

                    Self::deposit_event(Event::TaskAssigned {
                        task_id,
                        num_assignments,
                    });
                }
            }

            Self::deposit_event(Event::EpochTasksAutoAssigned {
                epoch,
                tasks_assigned,
            });

            tasks_assigned
        }
    }
}

/// Implement `EpochObserver` for the task-registry pallet.
/// On new epoch, auto-assign any pending tasks to available workers.
impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(epoch: u32) {
        pallet::Pallet::<T>::auto_assign_pending_tasks(epoch);
    }
}
