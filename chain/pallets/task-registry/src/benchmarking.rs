//! ADRs 0095–0096. Exercise full and exhausted pages, release and backfill.
use super::*;
use frame_benchmarking::v2::*;
use frame_support::traits::Get;
use frame_system::RawOrigin;

fn placements<T: Config>() -> u32 {
    T::MaxCrtPrimes::get() * T::MinWorkersPerShard::get()
}

fn populate<T: Config>(capacity: u16) {
    // The standalone runner uses --genesis-builder=none. Seed the same
    // version as fresh genesis before the measured dispatch. The migration
    // case explicitly downgrades the marker after creating legacy rows.
    crate::pallet::STORAGE_VERSION.put::<Pallet<T>>();
    let mut workers = BoundedVec::<T::AccountId, T::MaxActiveWorkers>::default();
    let declarations = RuntimeFingerprints::try_from(
        (1..=MAX_RUNTIME_FINGERPRINTS)
            .map(|i| [i as u8; 32])
            .collect::<sp_std::vec::Vec<_>>(),
    )
    .unwrap();
    for i in 0..T::MaxActiveWorkers::get() {
        let worker: T::AccountId = account("worker", i, 0);
        WorkerCapabilities::<T>::insert(
            &worker,
            WorkerCapabilityData {
                worker_id: worker.clone(),
                gpu_memory_gb: 8,
                bandwidth_mbps: 100,
                reliability_bps: 9000,
                max_concurrent_shards: capacity,
                active: true,
            },
        );
        WorkerRuntimeFingerprints::<T>::insert(&worker, &declarations);
        workers.try_push(worker).unwrap();
    }
    ActiveWorkers::<T>::put(workers);
    let shards = T::MaxCrtPrimes::get() as usize;
    let primes = [
        59u64, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
    ];
    let mut queue = BoundedVec::<TaskId, T::MaxPendingTasksPerEpoch>::default();
    for id in 0..u64::from(T::MaxPendingTasksPerEpoch::get()) {
        Tasks::<T>::insert(
            id,
            TrainingTaskData {
                id,
                epoch: 1,
                model_hash: [3; 32],
                model: ModelSpecData {
                    name: b"bench".to_vec().try_into().unwrap(),
                    parameter_count: 1_000_000_000,
                    num_shards: shards as u16,
                    model_hash: [3; 32],
                },
                min_train_steps: 1,
                crt_primes: primes[..shards].to_vec().try_into().unwrap(),
                status: TaskStatus::Pending,
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(SketchConfig {
                    quantization_bits: 16,
                    max_l2_norm_quantized: 1u128 << 60,
                    sketch_dim: 256,
                    opened_coords_per_round: 256,
                    params_id: [5; 32],
                    min_worker_stake: 1000,
                }),
                expected_round_cost: 1000,
                task_profile: Default::default(),
                privacy_tier: PrivacyTier::SpotCheck,
            },
        );
        queue.try_push(id).unwrap();
    }
    PendingTasksByEpoch::<T>::insert(1, queue);
    ActiveTaskCount::<T>::put(T::MaxPendingTasksPerEpoch::get());
}

#[benchmarks]
mod benchmarks {
    use super::*;

    #[benchmark]
    fn assign_task() {
        let owner: T::AccountId = account("creator", 0, 0);
        populate::<T>(1);
        TaskCreators::<T>::insert(0, &owner);
        #[extrinsic_call]
        _(RawOrigin::Signed(owner), 0);
        let rows = TaskAssignments::<T>::get(0);
        assert_eq!(rows.len() as u32, placements::<T>());
        for row in rows {
            assert_eq!(WorkerAssignedShards::<T>::get(row.worker_id), 1);
        }
    }

    #[benchmark]
    fn auto_assign_epoch_tasks() {
        let caller: T::AccountId = whitelisted_caller();
        let page = T::MaxTasksPerAssignmentCall::get();
        // Supply enough *global* slots for all eight tasks (two per
        // account in the runtime), with a full 64-task queue.
        let capacity = (placements::<T>() * page).div_ceil(T::MaxActiveWorkers::get());
        populate::<T>(capacity as u16);
        #[extrinsic_call]
        _(RawOrigin::Signed(caller), 1, u32::MAX);
        for id in 0..u64::from(page) {
            assert_eq!(
                TaskAssignments::<T>::get(id).len() as u32,
                placements::<T>()
            );
        }
        let mut total = 0;
        for worker in ActiveWorkers::<T>::get() {
            let used = WorkerAssignedShards::<T>::get(worker);
            assert!(used <= capacity);
            total += used;
        }
        assert_eq!(total, page * placements::<T>());
    }

    #[benchmark]
    fn saturated_assignment_page() {
        let caller: T::AccountId = whitelisted_caller();
        populate::<T>(1);
        let filled = T::MaxActiveWorkers::get() / placements::<T>();
        assert_eq!(
            Pallet::<T>::auto_assign_pending_tasks_bounded(1, filled),
            filled
        );
        let queue = PendingTasksByEpoch::<T>::get(1);
        #[extrinsic_call]
        auto_assign_epoch_tasks(RawOrigin::Signed(caller), 1, u32::MAX);
        let mut expected = queue.into_inner();
        let limit = (T::MaxTasksPerAssignmentCall::get() as usize).min(expected.len());
        expected.rotate_left(limit);
        assert_eq!(PendingTasksByEpoch::<T>::get(1).into_inner(), expected);
        assert!(!TaskAssignments::<T>::contains_key(u64::from(filled)));
    }

    #[benchmark]
    fn complete_task() {
        use frame_support::traits::{Currency, NamedReservableCurrency};
        use sp_runtime::traits::Saturating;
        let owner: T::AccountId = account("creator", 0, 0);
        let caller: T::AccountId = whitelisted_caller();
        populate::<T>(1);
        let budget = T::MinTaskRewardBudget::get();
        let _ = T::Currency::make_free_balance_be(
            &owner,
            budget.saturating_add(T::Currency::minimum_balance()),
        );
        T::Currency::reserve_named(&TASK_RESERVE_ID, &owner, budget).unwrap();
        TaskRewardEscrow::<T>::insert(0, budget);
        CreatorRewardEscrowTotal::<T>::insert(&owner, budget);
        TaskCreators::<T>::insert(0, &owner);
        Pallet::<T>::assign_task(RawOrigin::Signed(owner.clone()).into(), 0).unwrap();
        let rows = TaskAssignments::<T>::get(0);
        assert_eq!(rows.len() as u32, placements::<T>());
        Pallet::<T>::request_task_completion(RawOrigin::Signed(owner.clone()).into(), 0).unwrap();
        frame_system::Pallet::<T>::set_block_number(
            TaskCompletionRequests::<T>::get(0).unwrap().complete_after,
        );
        #[extrinsic_call]
        _(RawOrigin::Signed(caller), 0);
        assert_eq!(Tasks::<T>::get(0).unwrap().status, TaskStatus::Completed);
        assert!(!TaskAssignments::<T>::contains_key(0));
        assert!(!TaskRewardEscrow::<T>::contains_key(0));
        for row in rows {
            assert!(!WorkerAssignedShards::<T>::contains_key(row.worker_id));
        }
    }

    #[benchmark]
    fn migrate_assignments() {
        use frame_support::traits::{Hooks, StorageVersion};
        let tasks = crate::capacity::MIGRATION_TASKS_PER_PAGE;
        let capacity = (placements::<T>() * tasks).div_ceil(T::MaxActiveWorkers::get());
        populate::<T>(capacity as u16);
        assert_eq!(
            Pallet::<T>::auto_assign_pending_tasks_bounded(1, tasks),
            tasks
        );
        for worker in ActiveWorkers::<T>::get() {
            WorkerAssignedShards::<T>::remove(worker);
        }
        StorageVersion::new(1).put::<Pallet<T>>();
        #[block]
        {
            let _ = <Pallet<T> as Hooks<frame_system::pallet_prelude::BlockNumberFor<T>>>::on_initialize(
                frame_system::Pallet::<T>::block_number()
            );
        }
        assert!(AssignmentMigrateCursor::<T>::exists());
        assert!(!AssignmentMigrationBlocked::<T>::exists());
        let total: u32 = ActiveWorkers::<T>::get()
            .into_iter()
            .map(|worker| WorkerAssignedShards::<T>::get(worker))
            .sum();
        assert_eq!(total, tasks * placements::<T>());
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}
