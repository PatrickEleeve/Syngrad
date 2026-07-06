use crate as flchain_task_registry;

use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstU16, ConstU32, ConstU128},
};
use sp_runtime::BuildStorage;

use crate::{
    CreateTaskParams, ModelSpec, SketchConfig, TaskStatus, TrainingTask, VerificationProfile,
    WorkerCapabilityData, assign_shards,
};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        TaskRegistry: flchain_task_registry,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
    type AccountData = pallet_balances::AccountData<u128>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type Balance = u128;
    type AccountStore = System;
    type ExistentialDeposit = ConstU128<1>;
    type ReserveIdentifier = [u8; 8];
    type MaxReserves = ConstU32<8>;
}

impl crate::Config for Test {
    type MaxModelNameLen = ConstU32<32>;
    type MaxCrtPrimes = ConstU32<8>;
    type MaxAssignmentsPerTask = ConstU32<8>;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = frame_support::traits::ConstBool<true>;
    type Currency = Balances;
    type MinWorkerBond = ConstU128<1_000>;
    type MinAggregatorBond = ConstU128<5_000>;
    type MaxCheckpointCidLen = ConstU32<96>;
}

fn v2_sketch_config() -> SketchConfig {
    SketchConfig {
        quantization_bits: 24,
        max_l2_norm_quantized: 10 * (1u128 << 24),
        sketch_dim: 128,
        opened_coords_per_round: 32,
        params_id: [7u8; 32],
        min_worker_stake: 1_000,
    }
}

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    // Fund the accounts used by the worker-registration tests so they can
    // reserve the registration bond.
    pallet_balances::GenesisConfig::<Test> {
        balances: (1u64..=100).map(|a| (a, 1_000_000u128)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis");
    storage.into()
}

#[test]
fn scheduler_assigns_every_shard() {
    let task = TrainingTask {
        id: 1,
        epoch: 3,
        model_hash: [7u8; 32],
        model: ModelSpec {
            name: b"gpt-7b".to_vec(),
            parameter_count: 7_000_000_000,
            num_shards: 4,
            model_hash: [7u8; 32],
        },
        min_train_steps: 50,
        crt_primes: vec![59, 61, 67, 71],
        status: TaskStatus::Pending,
        verification_profile: VerificationProfile::V1Norm,
        sketch_config: None,
    };
    let workers = vec![
        WorkerCapabilityData {
            worker_id: 1u64,
            gpu_memory_gb: 80,
            bandwidth_mbps: 5_000,
            reliability_bps: 9_900,
            max_concurrent_shards: 4,
            active: true,
        },
        WorkerCapabilityData {
            worker_id: 2u64,
            gpu_memory_gb: 24,
            bandwidth_mbps: 1_000,
            reliability_bps: 9_200,
            max_concurrent_shards: 2,
            active: true,
        },
    ];

    let assignments = assign_shards(&task, &workers);

    assert_eq!(assignments.len(), 4);
    assert_eq!(assignments[0].worker_id, 1);
    assert_eq!(assignments[0].shard_index, 0);
    assert_eq!(assignments[3].shard_index, 3);
}

#[test]
fn pallet_registers_workers_and_assigns_tasks() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(2),
            24,
            1_000,
            9_200,
            2,
        ));

        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 5,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        let task = TaskRegistry::tasks(0).expect("task stored");
        assert_eq!(task.status, TaskStatus::Assigned);
        let assignments = TaskRegistry::task_assignments(0);
        assert_eq!(assignments.len(), 4);
        assert_eq!(assignments[0].worker_id, 1u64);
    });
}

#[test]
fn pallet_accepts_v2_sketch_tasks_with_complete_config() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 5,
                model_name: BoundedVec::try_from(b"v2-gpt".to_vec()).expect("model name"),
                parameter_count: 1_000_000,
                num_shards: 2,
                model_hash: [4u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(v2_sketch_config()),
            },
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        assert_eq!(task.verification_profile, VerificationProfile::V2Sketch);
        assert_eq!(
            task.sketch_config
                .expect("sketch config")
                .opened_coords_per_round,
            32
        );
    });
}

#[test]
fn pallet_rejects_v2_sketch_tasks_without_config() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::root(),
                CreateTaskParams {
                    epoch: 5,
                    model_name: BoundedVec::try_from(b"v2-gpt".to_vec()).expect("model name"),
                    parameter_count: 1_000_000,
                    num_shards: 2,
                    model_hash: [4u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: None,
                },
            ),
            crate::Error::<Test>::SketchConfigMissing
        );
    });
}

#[test]
fn worker_registration_fails_when_active_index_is_full() {
    new_test_ext().execute_with(|| {
        for worker in 1..=8u64 {
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(worker),
                16,
                1_000,
                9_900,
                1,
            ));
        }

        assert_noop!(
            TaskRegistry::register_worker(RuntimeOrigin::signed(9), 16, 1_000, 9_900, 1),
            crate::Error::<Test>::TooManyActiveWorkers
        );
        assert!(TaskRegistry::worker_capabilities(9).is_none());
        assert_eq!(TaskRegistry::active_workers().len(), 8);
    });
}

#[test]
fn reactivating_worker_fails_when_active_index_is_full() {
    new_test_ext().execute_with(|| {
        for worker in 1..=8u64 {
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(worker),
                16,
                1_000,
                9_900,
                1,
            ));
        }
        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(1),
            false
        ));
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(9),
            16,
            1_000,
            9_900,
            1,
        ));

        assert_noop!(
            TaskRegistry::set_worker_active(RuntimeOrigin::signed(1), true),
            crate::Error::<Test>::TooManyActiveWorkers
        );
        assert!(
            !TaskRegistry::worker_capabilities(1)
                .expect("worker exists")
                .active
        );
        assert_eq!(TaskRegistry::active_workers().len(), 8);
    });
}

#[test]
fn self_reported_reliability_does_not_boost_scheduler_score() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            10_000,
            1,
        ));

        let worker = TaskRegistry::worker_capabilities(1).expect("worker exists");
        assert_eq!(worker.reliability_bps, 5_000);
    });
}

#[test]
fn pallet_completes_task() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 1,
                model_name: BoundedVec::try_from(b"tiny".to_vec()).expect("model name"),
                parameter_count: 123,
                num_shards: 1,
                model_hash: [9u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        assert_ok!(TaskRegistry::complete_task(RuntimeOrigin::root(), 0));
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Completed
        );
    });
}

// ---------- Epoch auto-assignment tests ----------

#[test]
fn auto_assign_pending_tasks_assigns_and_records_epoch() {
    new_test_ext().execute_with(|| {
        // Register workers.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));

        // Create a pending task.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 5,
                model_name: BoundedVec::try_from(b"test".to_vec()).expect("model name"),
                parameter_count: 1_000,
                num_shards: 2,
                model_hash: [1u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        // Verify task is pending.
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Pending
        );

        // Simulate epoch observer call.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(5);

        // Task should now be assigned.
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Assigned
        );

        // Task assignments should exist.
        let assignments = TaskRegistry::task_assignments(0);
        assert_eq!(assignments.len(), 2);

        // Epoch assignments should be recorded.
        let epoch_assignments = TaskRegistry::epoch_assignments(5);
        assert_eq!(epoch_assignments.len(), 2);
    });
}

#[test]
fn auto_assign_skips_already_assigned_tasks() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));

        // Create and manually assign a task.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 1,
                model_name: BoundedVec::try_from(b"assigned".to_vec()).expect("model name"),
                parameter_count: 500,
                num_shards: 1,
                model_hash: [2u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        // Create a pending task.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 2,
                model_name: BoundedVec::try_from(b"pending".to_vec()).expect("model name"),
                parameter_count: 500,
                num_shards: 1,
                model_hash: [3u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        // Epoch observer should only assign the pending task.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(2);

        // Only task 1 should have been auto-assigned.
        let epoch_assignments = TaskRegistry::epoch_assignments(2);
        assert_eq!(epoch_assignments.len(), 1);
        assert_eq!(epoch_assignments[0].task_id, 1);
    });
}

#[test]
fn auto_assign_does_nothing_with_no_workers() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 1,
                model_name: BoundedVec::try_from(b"orphan".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [4u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(1);

        // Task should still be pending.
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Pending
        );
        assert!(TaskRegistry::epoch_assignments(1).is_empty());
    });
}

#[test]
fn epoch_observer_processes_only_one_indexed_task() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));

        for name in [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ] {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::root(),
                CreateTaskParams {
                    epoch: 7,
                    model_name: BoundedVec::try_from(name.to_vec()).expect("model name"),
                    parameter_count: 100,
                    num_shards: 1,
                    model_hash: [7u8; 32],
                    min_train_steps: 10,
                    crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                    verification_profile: VerificationProfile::V1Norm,
                    sketch_config: None,
                },
            ));
        }

        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(7);

        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(
            TaskRegistry::tasks(1).expect("task exists").status,
            TaskStatus::Pending
        );
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(7).len(), 2);

        assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
            RuntimeOrigin::root(),
            7,
            2,
        ));
        assert_eq!(
            TaskRegistry::tasks(1).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(
            TaskRegistry::tasks(2).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert!(TaskRegistry::pending_tasks_by_epoch(7).is_empty());
    });
}

#[test]
fn epoch_observer_uses_epoch_index_only() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));

        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 9,
                model_name: BoundedVec::try_from(b"later".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [9u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 8,
                model_name: BoundedVec::try_from(b"now".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [8u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(8);

        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Pending
        );
        assert_eq!(
            TaskRegistry::tasks(1).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(9).len(), 1);
        assert!(TaskRegistry::pending_tasks_by_epoch(8).is_empty());
    });
}

#[test]
fn advance_task_epoch_unchecked_requires_assigned_state() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        // Pending (not yet assigned) tasks cannot advance.
        assert_noop!(
            TaskRegistry::advance_task_epoch_unchecked(0),
            crate::Error::<Test>::TaskNotAssignable,
        );

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_eq!(TaskRegistry::advance_task_epoch_unchecked(0).unwrap(), 2);
        assert_eq!(TaskRegistry::tasks(0).unwrap().epoch, 2);

        assert_ok!(TaskRegistry::complete_task(RuntimeOrigin::root(), 0));
        assert_noop!(
            TaskRegistry::advance_task_epoch_unchecked(0),
            crate::Error::<Test>::TaskNotAssignable,
        );

        assert_noop!(
            TaskRegistry::advance_task_epoch_unchecked(99),
            crate::Error::<Test>::TaskNotFound,
        );
    });
}

#[test]
fn round_records_require_bond_and_are_unique_per_epoch() {
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(1);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_500,
            9_900,
            4,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
            },
        ));

        // Unbonded accounts cannot anchor rounds.
        assert_noop!(
            TaskRegistry::record_round(
                RuntimeOrigin::signed(9),
                0,
                1,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy-checkpoint".to_vec(),
            ),
            crate::Error::<Test>::AggregatorNotBonded,
        );

        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9)));
        assert_noop!(
            TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9)),
            crate::Error::<Test>::AggregatorAlreadyBonded,
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::reserved_balance(9),
            5_000
        );

        // Future epochs cannot be anchored; the task is at epoch 1.
        assert_noop!(
            TaskRegistry::record_round(
                RuntimeOrigin::signed(9),
                0,
                2,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy-checkpoint".to_vec(),
            ),
            crate::Error::<Test>::RoundEpochInFuture,
        );

        assert_ok!(TaskRegistry::record_round(
            RuntimeOrigin::signed(9),
            0,
            1,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"bafy-checkpoint".to_vec(),
        ));
        let record = TaskRegistry::round_records(0, 1).expect("record stored");
        assert_eq!(record.aggregator, 9);
        assert_eq!(record.participant_set_hash, [1u8; 32]);
        assert_eq!(record.transcript_hash, [2u8; 32]);
        assert_eq!(record.aggregate_sketch_hash, [3u8; 32]);
        assert_eq!(record.checkpoint_cid.to_vec(), b"bafy-checkpoint".to_vec());

        // Exactly one record per (task, epoch): conflicting resubmission is
        // rejected (and becomes slashable evidence in Phase C).
        assert_noop!(
            TaskRegistry::record_round(
                RuntimeOrigin::signed(9),
                0,
                1,
                [9u8; 32],
                [9u8; 32],
                [9u8; 32],
                b"other".to_vec(),
            ),
            crate::Error::<Test>::RoundAlreadyRecorded,
        );

        // Unknown tasks and oversized CIDs are rejected.
        assert_noop!(
            TaskRegistry::record_round(
                RuntimeOrigin::signed(9),
                77,
                1,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"cid".to_vec(),
            ),
            crate::Error::<Test>::TaskNotFound,
        );
        assert_noop!(
            TaskRegistry::record_round(
                RuntimeOrigin::signed(9),
                0,
                0,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                vec![7u8; 97],
            ),
            crate::Error::<Test>::CheckpointCidTooLong,
        );
    });
}
