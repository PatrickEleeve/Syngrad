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
    ModelHash, ModelSpec, ModelSpecData, ShardAssignment, ShardAssignmentData, TaskId, TaskStatus,
    TrainingTask, TrainingTaskData, WorkerCapability, WorkerCapabilityData,
};

pub type ModelNameOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxModelNameLen>;
pub type CrtPrimesOf<T> = BoundedVec<u64, <T as pallet::Config>::MaxCrtPrimes>;
pub type TrainingTaskOf<T> = TrainingTaskData<ModelNameOf<T>, CrtPrimesOf<T>>;
pub type WorkerCapabilityOf<T> = WorkerCapabilityData<<T as frame_system::Config>::AccountId>;
pub type ShardAssignmentOf<T> = ShardAssignmentData<<T as frame_system::Config>::AccountId>;

#[derive(Clone, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo, RuntimeDebug)]
pub struct CreateTaskParams<Name, Primes> {
    pub epoch: u32,
    pub model_name: Name,
    pub parameter_count: u64,
    pub num_shards: u16,
    pub model_hash: ModelHash,
    pub min_train_steps: u32,
    pub crt_primes: Primes,
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;

    use super::{
        CreateTaskParams, CrtPrimesOf, ModelNameOf, ModelSpecData, ShardAssignmentOf, TaskId,
        TaskStatus, TrainingTaskOf, WorkerCapabilityOf, assign_shards,
    };

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxModelNameLen: Get<u32>;

        #[pallet::constant]
        type MaxCrtPrimes: Get<u32>;

        #[pallet::constant]
        type MaxAssignmentsPerTask: Get<u32>;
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
        TaskCreated {
            task_id: TaskId,
            num_shards: u16,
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
    }

    #[pallet::error]
    pub enum Error<T> {
        InvalidReliability,
        InvalidShardCount,
        TaskNotFound,
        NoWorkersRegistered,
        TooManyAssignments,
        CrtPrimeCountMismatch,
        TaskAlreadyCompleted,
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
                params.num_shards as usize == params.crt_primes.len(),
                Error::<T>::CrtPrimeCountMismatch
            );

            let task_id = NextTaskId::<T>::get();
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

            let workers = WorkerCapabilities::<T>::iter()
                .filter_map(|(_, worker)| worker.active.then_some(worker))
                .collect::<sp_std::vec::Vec<_>>();
            ensure!(!workers.is_empty(), Error::<T>::NoWorkersRegistered);

            let assignments = assign_shards(&task, &workers);
            let assignments =
                BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::try_from(assignments)
                    .map_err(|_| Error::<T>::TooManyAssignments)?;

            task.status = TaskStatus::Assigned;
            Tasks::<T>::insert(task_id, task);
            let num_assignments = assignments.len() as u32;
            TaskAssignments::<T>::insert(task_id, assignments);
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
                task.status = TaskStatus::Completed;
                Ok(())
            })?;

            Self::deposit_event(Event::TaskCompleted { task_id });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        pub fn assignments_for(
            task_id: TaskId,
        ) -> BoundedVec<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask> {
            TaskAssignments::<T>::get(task_id)
        }

        /// Auto-assign all pending tasks to available workers.
        ///
        /// Called by the `EpochObserver` implementation on each epoch transition.
        /// Iterates all tasks with `Pending` status, assigns shards to active
        /// workers, and records the assignments in `EpochAssignments`.
        pub fn auto_assign_pending_tasks(epoch: u32) {
            let workers: sp_std::vec::Vec<_> = WorkerCapabilities::<T>::iter()
                .filter_map(|(_, worker)| worker.active.then_some(worker))
                .collect();

            if workers.is_empty() {
                return;
            }

            let mut tasks_assigned = 0u32;
            let mut epoch_all_assignments: sp_std::vec::Vec<ShardAssignmentOf<T>> =
                sp_std::vec::Vec::new();

            // Iterate all tasks and assign any that are still pending.
            let pending_tasks: sp_std::vec::Vec<_> = Tasks::<T>::iter()
                .filter(|(_, task)| task.status == TaskStatus::Pending)
                .collect();

            for (task_id, mut task) in pending_tasks {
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
                    epoch_all_assignments.extend(assignments);
                    tasks_assigned = tasks_assigned.saturating_add(1);

                    Self::deposit_event(Event::TaskAssigned {
                        task_id,
                        num_assignments,
                    });
                }
            }

            // Store epoch assignments (truncate if exceeds bound).
            let epoch_bounded =
                BoundedVec::<ShardAssignmentOf<T>, T::MaxAssignmentsPerTask>::truncate_from(
                    epoch_all_assignments,
                );
            EpochAssignments::<T>::insert(epoch, epoch_bounded);

            Self::deposit_event(Event::EpochTasksAutoAssigned {
                epoch,
                tasks_assigned,
            });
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
