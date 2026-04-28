use crate as flchain_task_registry;

use frame_support::{BoundedVec, assert_ok, construct_runtime, derive_impl, traits::ConstU32};
use sp_runtime::BuildStorage;

use crate::{
    CreateTaskParams, ModelSpec, TaskStatus, TrainingTask, WorkerCapabilityData, assign_shards,
};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        TaskRegistry: flchain_task_registry,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
}

impl crate::Config for Test {
    type MaxModelNameLen = ConstU32<32>;
    type MaxCrtPrimes = ConstU32<8>;
    type MaxAssignmentsPerTask = ConstU32<8>;
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage")
        .into()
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
