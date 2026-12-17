mod capacity;

use crate as flchain_task_registry;

use std::cell::RefCell;

use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstU16, ConstU32, ConstU128},
};
use sp_runtime::BuildStorage;

use crate::{
    CreateTaskParams, ModelSpec, PrivacyTier, SketchConfig, TaskStatus, TrainingTask,
    VerificationProfile, WorkerCapabilityData, assign_shards,
};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::parameter_types! { pub static RewardsActive: bool = true; }

thread_local! {
    static COMPLETION_DRAINED: RefCell<bool> = const { RefCell::new(true) };
    static COMPLETION_OBSERVER_REJECTS: RefCell<bool> = const { RefCell::new(false) };
    static COMPLETION_REQUESTS_OBSERVED: RefCell<Vec<(crate::TaskId, u32)>> = const { RefCell::new(Vec::new()) };
    static COMPLETIONS_OBSERVED: RefCell<Vec<(crate::TaskId, u32)>> = const { RefCell::new(Vec::new()) };
    static RUNTIME_REQUIREMENT: RefCell<crate::TaskRuntimeRequirement> =
        const { RefCell::new(crate::TaskRuntimeRequirement::Unrestricted) };
}

/// ADR 0050 mock: every task resolves to `RUNTIME_REQUIREMENT`.
pub struct MockRuntimeFingerprint;

impl crate::TaskRuntimeFingerprint for MockRuntimeFingerprint {
    fn pin_task_runtime_fingerprint(_task_id: crate::TaskId) -> crate::TaskRuntimeRequirement {
        RUNTIME_REQUIREMENT.with(|value| *value.borrow())
    }
}

fn set_runtime_requirement(requirement: crate::TaskRuntimeRequirement) {
    RUNTIME_REQUIREMENT.with(|value| *value.borrow_mut() = requirement);
}

thread_local! {
    pub static WORKER_LIABILITY: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

pub struct MockUnbondGuard;

impl crate::WorkerUnbondGuard<u64> for MockUnbondGuard {
    fn has_outstanding_liability(_worker: &u64) -> bool {
        WORKER_LIABILITY.with(|value| value.get())
    }
}

pub struct MockCompletionGuard;

impl crate::TaskCompletionGuard for MockCompletionGuard {
    fn is_drained(_task_id: crate::TaskId, _drain_epoch: u32) -> bool {
        COMPLETION_DRAINED.with(|value| *value.borrow())
    }
}

pub struct MockCompletionObserver;

impl crate::TaskCompletionObserver for MockCompletionObserver {
    fn on_requested(
        task_id: crate::TaskId,
        drain_epoch: u32,
    ) -> frame_support::dispatch::DispatchResult {
        if COMPLETION_OBSERVER_REJECTS.with(|value| *value.borrow()) {
            return Err(crate::Error::<Test>::TaskCompletionInFlight.into());
        }
        COMPLETION_REQUESTS_OBSERVED.with(|values| {
            values.borrow_mut().push((task_id, drain_epoch));
        });
        Ok(())
    }

    fn on_completed(task_id: crate::TaskId, drain_epoch: u32) {
        COMPLETIONS_OBSERVED.with(|values| {
            values.borrow_mut().push((task_id, drain_epoch));
        });
    }
}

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
    // Charge reads and writes even on an upgrade with no occupancy rows.
    type DbWeight = frame_support::weights::constants::RocksDbWeight;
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
    type MaxTrainSteps = ConstU32<500>;
    type RewardsActive = RewardsActive;
    type MinVerifierBond = ConstU128<1_000>;
    type MaxVerifiers = ConstU32<64>;
    type MaxModelNameLen = ConstU32<32>;
    type MaxCrtPrimes = ConstU32<8>;
    type MaxActiveWorkers = ConstU32<8>;
    type MaxPendingTasksPerEpoch = ConstU32<8>;
    type MaxTasksPerAssignmentCall = ConstU32<2>;
    type MaxAssignmentsPerTask = ConstU32<8>;
    type MinWorkersPerShard = ConstU32<1>;
    type MaxActiveTasks = ConstU32<8>;
    // Test mocks seed CurrentEpoch via on_new_epoch, so a constant provider is fine.
    type EpochProvider = ConstU32<0>;
    type TaskEpochObserver = ();
    type TaskCompletionGuard = MockCompletionGuard;
    type WorkerUnbondGuard = MockUnbondGuard;
    type VerifierUnbondGuard = ();
    type TaskRuntimeFingerprint = MockRuntimeFingerprint;
    type TaskCompletionObserver = MockCompletionObserver;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = frame_support::traits::ConstBool<true>;
    type Currency = Balances;
    type WeightInfo = ();
    type MinWorkerBond = ConstU128<1_000>;
    type EconomicSafetyMarginX100 = ConstU32<300>;
    type AuditProbabilityBps = ConstU16<2_500>;
    type AuditFailureSlashBps = ConstU16<1_000>;
    type MaxRewardPerCommitment = TestMaxReward;
    type AllowUnpricedTasks = frame_support::traits::ConstBool<true>;
    type MinAggregatorBond = ConstU128<5_000>;
    type DefaultUnbondingDelayBlocks = frame_support::traits::ConstU64<0>;
    type TaskCompletionCooldownBlocks = frame_support::traits::ConstU64<5>;
    type MaxCheckpointCidLen = ConstU32<96>;
    type MinTaskRewardBudget = ConstU128<10_000>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

/// Default funded task creator used by the tests.
const CREATOR: u64 = 50;
/// Default reward escrow used by the tests.
const BUDGET: u128 = 10_000;
/// Dead-at-genesis account used as the mock rewards pallet sovereign pot.
const REWARD_POT: u64 = 101;

fn v2_sketch_config() -> SketchConfig {
    SketchConfig {
        quantization_bits: 24,
        max_l2_norm_quantized: 10 * (1u128 << 24),
        sketch_dim: 128,
        opened_coords_per_round: 128,
        params_id: [7u8; 32],
        min_worker_stake: 1_000,
    }
}

pub(crate) fn new_test_ext() -> sp_io::TestExternalities {
    RewardsActive::set(true);
    COMPLETION_DRAINED.with(|value| *value.borrow_mut() = true);
    COMPLETION_OBSERVER_REJECTS.with(|value| *value.borrow_mut() = false);
    COMPLETION_REQUESTS_OBSERVED.with(|values| values.borrow_mut().clear());
    COMPLETIONS_OBSERVED.with(|values| values.borrow_mut().clear());
    set_runtime_requirement(crate::TaskRuntimeRequirement::Unrestricted);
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
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(<TaskRegistry as frame_support::traits::OnGenesis>::on_genesis);
    ext
}

fn request_and_complete_task(origin: RuntimeOrigin, task_id: crate::TaskId) {
    assert_ok!(TaskRegistry::request_task_completion(
        origin.clone(),
        task_id
    ));
    let ready = TaskRegistry::task_completion_request(task_id)
        .expect("completion request")
        .complete_after;
    System::set_block_number(ready);
    assert_ok!(TaskRegistry::complete_task(origin, task_id));
}

#[test]
fn scheduler_assigns_every_shard() {
    let task = TrainingTask {
        task_profile: Default::default(),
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
        expected_round_cost: 0,
        privacy_tier: PrivacyTier::SpotCheck,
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

    let assignments = assign_shards(&task, &workers, 1).expect("complete assignment");

    assert_eq!(assignments.len(), 4);
    assert_eq!(assignments[0].worker_id, 1);
    assert_eq!(assignments[0].shard_index, 0);
    assert_eq!(assignments[3].shard_index, 3);
}

#[test]
fn scheduler_builds_distinct_three_worker_cohorts_per_shard() {
    let task = TrainingTask {
        task_profile: Default::default(),
        id: 9,
        epoch: 1,
        model_hash: [9u8; 32],
        model: ModelSpec {
            name: b"cohort".to_vec(),
            parameter_count: 1_000,
            num_shards: 2,
            model_hash: [9u8; 32],
        },
        min_train_steps: 8,
        crt_primes: vec![59, 61],
        status: TaskStatus::Pending,
        verification_profile: VerificationProfile::V2Sketch,
        sketch_config: Some(v2_sketch_config()),
        expected_round_cost: 0,
        privacy_tier: PrivacyTier::SpotCheck,
    };
    let workers = (1u64..=3)
        .map(|worker_id| WorkerCapabilityData {
            worker_id,
            gpu_memory_gb: 24,
            bandwidth_mbps: 1_000,
            reliability_bps: 9_500,
            max_concurrent_shards: 2,
            active: true,
        })
        .collect::<Vec<_>>();

    let assignments = assign_shards(&task, &workers, 3).expect("complete cohorts");

    assert_eq!(assignments.len(), 6);
    for shard_index in 0..2 {
        let cohort = assignments
            .iter()
            .filter(|assignment| assignment.shard_index == shard_index)
            .map(|assignment| assignment.worker_id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(cohort, std::collections::BTreeSet::from([1, 2, 3]));
    }
}

#[test]
fn scheduler_rejects_schedule_when_distinct_cohort_is_too_small() {
    let task = TrainingTask {
        task_profile: Default::default(),
        id: 10,
        epoch: 1,
        model_hash: [10u8; 32],
        model: ModelSpec {
            name: b"short-cohort".to_vec(),
            parameter_count: 1_000,
            num_shards: 1,
            model_hash: [10u8; 32],
        },
        min_train_steps: 8,
        crt_primes: vec![59],
        status: TaskStatus::Pending,
        verification_profile: VerificationProfile::V2Sketch,
        sketch_config: Some(v2_sketch_config()),
        expected_round_cost: 0,
        privacy_tier: PrivacyTier::SpotCheck,
    };
    let workers = (1u64..=2)
        .map(|worker_id| WorkerCapabilityData {
            worker_id,
            gpu_memory_gb: 24,
            bandwidth_mbps: 1_000,
            reliability_bps: 9_500,
            max_concurrent_shards: 8,
            active: true,
        })
        .collect::<Vec<_>>();

    assert!(assign_shards(&task, &workers, 3).is_none());

    // Repeating one ActiveWorkers identity must not manufacture a third
    // threshold holder, even if the corrupt duplicate carries capacity.
    let duplicate_workers = vec![workers[0].clone(), workers[0].clone(), workers[1].clone()];
    assert!(assign_shards(&task, &duplicate_workers, 3).is_none());
}

#[test]
fn scheduler_finds_feasible_non_greedy_capacity_matching() {
    let task = TrainingTask {
        task_profile: Default::default(),
        id: 11,
        epoch: 1,
        model_hash: [11u8; 32],
        model: ModelSpec {
            name: b"capacity-matching".to_vec(),
            parameter_count: 1_000,
            num_shards: 3,
            model_hash: [11u8; 32],
        },
        min_train_steps: 8,
        crt_primes: vec![59, 61, 67],
        status: TaskStatus::Pending,
        verification_profile: VerificationProfile::V2Sketch,
        sketch_config: Some(v2_sketch_config()),
        expected_round_cost: 0,
        privacy_tier: PrivacyTier::SpotCheck,
    };
    // Score order is also 1, 2, 3, 4. The retired cursor-greedy scheduler
    // produced [1,2,3], [4,2,3], then only [4,3] and incorrectly rejected the
    // task. A complete matching exists: worker 1 covers one shard, worker 2
    // covers two, and workers 3+4 cover all three.
    let workers = vec![
        WorkerCapabilityData {
            worker_id: 1,
            gpu_memory_gb: 80,
            bandwidth_mbps: 5_000,
            reliability_bps: 9_900,
            max_concurrent_shards: 1,
            active: true,
        },
        WorkerCapabilityData {
            worker_id: 2,
            gpu_memory_gb: 48,
            bandwidth_mbps: 2_000,
            reliability_bps: 9_500,
            max_concurrent_shards: 2,
            active: true,
        },
        WorkerCapabilityData {
            worker_id: 3,
            gpu_memory_gb: 24,
            bandwidth_mbps: 1_000,
            reliability_bps: 9_000,
            max_concurrent_shards: 3,
            active: true,
        },
        WorkerCapabilityData {
            worker_id: 4,
            gpu_memory_gb: 16,
            bandwidth_mbps: 500,
            reliability_bps: 8_500,
            max_concurrent_shards: 3,
            active: true,
        },
    ];

    let assignments = assign_shards(&task, &workers, 3).expect("feasible max-flow matching");

    assert_eq!(assignments.len(), 9);
    for shard_index in 0..3 {
        assert_eq!(
            assignments
                .iter()
                .filter(|assignment| assignment.shard_index == shard_index)
                .count(),
            3
        );
    }
    for worker_id in [3, 4] {
        assert_eq!(
            assignments
                .iter()
                .filter(|assignment| assignment.worker_id == worker_id)
                .count(),
            3
        );
    }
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 5,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 5,
                model_name: BoundedVec::try_from(b"v2-gpt".to_vec()).expect("model name"),
                parameter_count: 1_000_000,
                num_shards: 2,
                model_hash: [4u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(v2_sketch_config()),
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        assert_eq!(task.verification_profile, VerificationProfile::V2Sketch);
        assert_eq!(
            task.sketch_config
                .expect("sketch config")
                .opened_coords_per_round,
            128
        );
    });
}

#[test]
fn pallet_rejects_v2_sketch_tasks_without_config() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 5,
                    model_name: BoundedVec::try_from(b"v2-gpt".to_vec()).expect("model name"),
                    parameter_count: 1_000_000,
                    num_shards: 2,
                    model_hash: [4u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: None,
                    expected_round_cost: 0,
                    privacy_tier: PrivacyTier::SpotCheck,
                },
                BUDGET,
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
        // The failed registration must not strand the bond it reserved.
        let reserved =
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::WORKER_RESERVE_ID, &9);
        assert_eq!(reserved, 0);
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
        // MED-3: only an Assigned task is completeable, so register a worker
        // and assign before completing.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"tiny".to_vec()).expect("model name"),
                parameter_count: 123,
                num_shards: 1,
                model_hash: [9u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        request_and_complete_task(RuntimeOrigin::root(), 0);
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Completed
        );
    });
}

#[test]
fn assign_task_rejects_already_assigned_tasks() {
    // HIGH-1: a task may be assigned exactly once — re-assigning an Assigned
    // task would overwrite its live schedule.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::TaskNotAssignable
        );
    });
}

#[test]
fn complete_task_requires_assigned_state() {
    // MED-3: a Pending task (never scheduled) and a Completed task (already
    // done) cannot be completed.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // Pending -> not completeable.
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::TaskNotAssignable
        );

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        request_and_complete_task(RuntimeOrigin::root(), 0);

        // Completed -> TaskAlreadyCompleted (and per-task index storage is
        // released by HIGH-2).
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::TaskAlreadyCompleted
        );
        assert!(TaskRegistry::task_assignments(0).is_empty());
        assert!(TaskRegistry::task_creators(0).is_none());
        assert_eq!(TaskRegistry::task_reward_escrow(0), 0);
        assert_eq!(TaskRegistry::active_task_count(), 0);
    });
}

#[test]
fn complete_task_releases_per_task_storage_and_frees_a_slot() {
    // HIGH-2: completed tasks are cleaned up, so the active-task counter
    // decrements and the freed slot can be reused.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        for _ in 0..8 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ));
        }
        assert_eq!(TaskRegistry::active_task_count(), 8);
        // Cap reached.
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ),
            crate::Error::<Test>::TooManyActiveTasks
        );

        // Completing frees a slot.
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        request_and_complete_task(RuntimeOrigin::root(), 0);
        assert_eq!(TaskRegistry::active_task_count(), 7);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        assert_eq!(TaskRegistry::active_task_count(), 8);
    });
}

#[test]
fn task_epoch_started_at_tracks_assignment_advance_and_completion() {
    // spec 46: `TaskEpochStartedAt` is the timestamp the permissionless
    // empty-epoch skip's grace window measures from. It must exist exactly
    // while a task has a live current epoch: stamped when the task flips to
    // `Assigned`, re-stamped on every `advance_task_epoch_unchecked`
    // (manual crank, empty-epoch skip and the aggregation epoch barrier
    // share this one path), and reclaimed with the rest of the per-task
    // index storage on completion.
    new_test_ext().execute_with(|| {
        System::set_block_number(7);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // Pending task: no current epoch, no stamp.
        assert!(TaskRegistry::task_epoch_started_at(0).is_none());

        System::set_block_number(8);
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_eq!(TaskRegistry::task_epoch_started_at(0), Some(8u64));

        // The same stamp path covers every epoch advance (fl-pow crank,
        // empty-epoch skip, aggregation barrier): block 9 becomes the new
        // epoch's start.
        System::set_block_number(9);
        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(0));
        assert_eq!(TaskRegistry::tasks(0).expect("task exists").epoch, 2);
        assert_eq!(TaskRegistry::task_epoch_started_at(0), Some(9u64));

        // Completion reclaims the stamp with the other per-task indexes.
        request_and_complete_task(RuntimeOrigin::root(), 0);
        assert!(TaskRegistry::task_epoch_started_at(0).is_none());
    });
}

#[test]
fn complete_task_refunds_only_the_undrawn_reward_escrow() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        let creator_free_before = pallet_balances::Pallet::<Test>::free_balance(CREATOR);
        let issuance_before = pallet_balances::Pallet::<Test>::total_issuance();
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 0,));

        // Already-drawn funding belongs to the reward pot and must survive
        // task completion; only the named-reserve remainder is refundable.
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 400), 400);
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 0);

        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(REWARD_POT),
            400
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(CREATOR),
            creator_free_before - 400,
        );
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::TASK_RESERVE_ID, &CREATOR),
            0,
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::total_issuance(),
            issuance_before
        );
        assert_eq!(TaskRegistry::task_reward_escrow(0), 0);
        System::assert_has_event(RuntimeEvent::TaskRegistry(
            crate::Event::TaskRewardRefunded {
                task_id: 0,
                creator: CREATOR,
                amount: BUDGET - 400,
            },
        ));
    });
}

#[test]
fn completing_one_task_does_not_refund_a_sibling_tasks_reserve() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            2,
        ));
        let creator_free_before = pallet_balances::Pallet::<Test>::free_balance(CREATOR);
        for _ in 0..2 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ));
        }
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 1));
        assert_eq!(
            TaskRegistry::creator_reward_escrow_total(CREATOR),
            BUDGET * 2
        );
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 400), 400);
        assert_eq!(
            TaskRegistry::creator_reward_escrow_total(CREATOR),
            BUDGET * 2 - 400
        );

        request_and_complete_task(RuntimeOrigin::root(), 0);
        assert_eq!(TaskRegistry::task_reward_escrow(0), 0);
        assert_eq!(TaskRegistry::task_reward_escrow(1), BUDGET);
        assert_eq!(TaskRegistry::task_creators(1), Some(CREATOR));
        assert_eq!(TaskRegistry::creator_reward_escrow_total(CREATOR), BUDGET);
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::TASK_RESERVE_ID, &CREATOR),
            BUDGET,
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(CREATOR),
            creator_free_before - BUDGET - 400,
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(REWARD_POT),
            400,
        );

        request_and_complete_task(RuntimeOrigin::root(), 1);
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::TASK_RESERVE_ID, &CREATOR),
            0,
        );
        assert_eq!(TaskRegistry::creator_reward_escrow_total(CREATOR), 0);
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(CREATOR),
            creator_free_before - 400,
        );
    });
}

#[test]
fn complete_task_cannot_consume_a_sibling_tasks_reserve_after_ledger_drift() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            2, // The two concurrent tasks each retain one slot.
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 1));
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::root(),
            0,
        ));
        let ready = TaskRegistry::task_completion_request(0)
            .expect("completion request")
            .complete_after;
        System::set_block_number(ready);

        // Simulate corrupt/legacy state: the aggregate named reserve is one
        // unit below the two authoritative task ledgers. It still exceeds
        // task 0's individual escrow, so checking only `unreserve_named`'s
        // remainder would silently take that unit from task 1.
        let (imbalance, remainder) =
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::slash_reserved_named(&crate::TASK_RESERVE_ID, &CREATOR, 1);
        assert_eq!(remainder, 0);
        drop(imbalance);
        let free_before = pallet_balances::Pallet::<Test>::free_balance(CREATOR);

        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::EscrowInvariantViolated,
        );

        assert_eq!(
            TaskRegistry::tasks(0).expect("task remains").status,
            TaskStatus::Assigned,
        );
        assert!(!TaskRegistry::task_assignments(0).is_empty());
        assert_eq!(TaskRegistry::task_creators(0), Some(CREATOR));
        assert_eq!(TaskRegistry::task_reward_escrow(0), BUDGET);
        assert_eq!(TaskRegistry::task_creators(1), Some(CREATOR));
        assert_eq!(TaskRegistry::task_reward_escrow(1), BUDGET);
        assert_eq!(
            TaskRegistry::creator_reward_escrow_total(CREATOR),
            BUDGET * 2
        );
        assert_eq!(TaskRegistry::active_task_count(), 2);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 2);
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(CREATOR),
            free_before
        );
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::TASK_RESERVE_ID, &CREATOR),
            BUDGET * 2 - 1,
        );
    });
}

#[test]
fn create_task_rejects_id_overflow_before_mutating() {
    // Codex P3: TaskIdOverflow must fire before pending/escrow writes.
    new_test_ext().execute_with(|| {
        crate::NextTaskId::<Test>::put(u64::MAX);
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(5),
                BUDGET,
            ),
            crate::Error::<Test>::TaskIdOverflow
        );
        assert!(TaskRegistry::tasks(u64::MAX).is_none());
        assert!(TaskRegistry::pending_tasks_by_epoch(5).is_empty());
        assert!(TaskRegistry::task_creators(u64::MAX).is_none());
        assert_eq!(TaskRegistry::next_task_id(), u64::MAX);
    });
}

#[test]
fn create_task_rejects_invalid_crt_primes() {
    // MED-7: pairwise-distinct, >1 primes only.
    new_test_ext().execute_with(|| {
        // Duplicate prime.
        let mut dup = default_task_params(1);
        dup.num_shards = 2;
        dup.crt_primes = BoundedVec::try_from(vec![59, 59]).expect("crt primes");
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), dup, BUDGET),
            crate::Error::<Test>::InvalidCrtPrimes
        );

        // A "prime" of 1 (and a duplicate) is invalid.
        let mut one = default_task_params(1);
        one.num_shards = 2;
        one.crt_primes = BoundedVec::try_from(vec![1, 59]).expect("crt primes");
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), one, BUDGET),
            crate::Error::<Test>::InvalidCrtPrimes
        );
    });
}

#[test]
fn create_task_rejects_composite_crt_primes() {
    new_test_ext().execute_with(|| {
        let mut params = default_task_params(1);
        params.num_shards = 2;
        // 77 = 7 * 11: the original admission rule accepted this; the
        // legacy CRT-prime field must still hold distinct primes.
        params.crt_primes = BoundedVec::try_from(vec![59u64, 77u64]).expect("crt primes");
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET,),
            crate::Error::<Test>::InvalidCrtPrimes
        );
    });
}

#[test]
fn create_task_rejects_degenerate_model_specs() {
    new_test_ext().execute_with(|| {
        let mut params = default_task_params(1);
        params.num_shards = 2;
        params.parameter_count = 0;
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params.clone(), BUDGET,),
            crate::Error::<Test>::InvalidModelSpec
        );

        let mut params = default_task_params(1);
        params.num_shards = 2;
        params.model_hash = [0u8; 32];
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET,),
            crate::Error::<Test>::InvalidModelSpec
        );
    });
}

#[test]
fn create_task_rejects_zero_min_train_steps() {
    // LOW-14: a zero-step task trains nothing.
    new_test_ext().execute_with(|| {
        let mut params = default_task_params(1);
        params.min_train_steps = 0;
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET),
            crate::Error::<Test>::InvalidMinTrainSteps
        );
    });
}

#[test]
fn create_task_rejects_epoch_zero() {
    // spec 45: rewards settlement never revisits epoch 0, so an epoch-0
    // task's escrow and reward pool would lock forever.
    new_test_ext().execute_with(|| {
        let mut params = default_task_params(1);
        params.epoch = 0;
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET),
            crate::Error::<Test>::InvalidEpoch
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 5,
                model_name: BoundedVec::try_from(b"test".to_vec()).expect("model name"),
                parameter_count: 1_000,
                num_shards: 2,
                model_hash: [1u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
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
    });
}

#[test]
fn blocked_prefix_rotates_and_assignment_can_resume() {
    new_test_ext().execute_with(|| {
        register_single_shard_worker(1);
        create_two_shard_task();
        for _ in 0..2 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(5),
                BUDGET
            ));
        }
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 0), 0);
        assert_eq!(
            TaskRegistry::pending_tasks_by_epoch(5).as_slice(),
            &[1, 2, 0]
        );
        // The smaller tasks need two independent slots on this page.
        register_single_shard_worker(2);
        assert_eq!(
            TaskRegistry::auto_assign_pending_tasks_bounded(5, u32::MAX),
            2
        );
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(5).as_slice(), &[0]);
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 1), 0);
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 1);
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 2);
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 1), 1);
        assert!(TaskRegistry::pending_tasks_by_epoch(5).is_empty());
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"assigned".to_vec()).expect("model name"),
                parameter_count: 500,
                num_shards: 1,
                model_hash: [2u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        // Create a pending task.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 2,
                model_name: BoundedVec::try_from(b"pending".to_vec()).expect("model name"),
                parameter_count: 500,
                num_shards: 1,
                model_hash: [3u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));

        // Epoch observer should only assign the pending task.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(2);

        // Only the pending task (id 1) is newly assigned; task 0 was already Assigned.
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(
            TaskRegistry::tasks(1).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(TaskRegistry::task_assignments(1).len(), 1);
        assert_eq!(TaskRegistry::task_assignments(1)[0].task_id, 1);
    });
}

#[test]
fn auto_assign_does_nothing_with_no_workers() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"orphan".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [4u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));

        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(1);

        // Task should still be pending.
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Pending
        );
        assert!(TaskRegistry::task_assignments(0).is_empty());
    });
}

#[test]
fn auto_assign_does_not_wedge_when_epoch_shard_count_exceeds_per_task_cap() {
    // MaxAssignmentsPerTask is 8. Five 2-shard tasks need 10 placements —
    // the removed epoch-wide EpochAssignments ledger would have left the
    // last task Pending forever (Codex P2).
    new_test_ext().execute_with(|| {
        for worker in 1u64..=5 {
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(worker),
                48,
                2_000,
                9_500,
                2,
            ));
        }
        for index in 0..5u8 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 3,
                    model_name: BoundedVec::try_from(vec![b't', index]).expect("model name"),
                    parameter_count: 100,
                    num_shards: 2,
                    model_hash: [index + 1; 32],
                    min_train_steps: 10,
                    crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                    verification_profile: VerificationProfile::V1Norm,
                    sketch_config: None,
                    expected_round_cost: 0,
                    privacy_tier: PrivacyTier::SpotCheck,
                },
                BUDGET,
            ));
        }

        assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
            RuntimeOrigin::root(),
            3,
            8,
        ));
        assert_eq!(
            TaskRegistry::pending_tasks_by_epoch(3).as_slice(),
            &[2, 3, 4]
        );
        assert_eq!(
            TaskRegistry::auto_assign_pending_tasks_bounded(3, u32::MAX),
            2
        );
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(3, 0), 1);
        for task_id in 0..5u64 {
            assert_eq!(
                TaskRegistry::tasks(task_id).expect("task exists").status,
                TaskStatus::Assigned
            );
            assert_eq!(TaskRegistry::task_assignments(task_id).len(), 2);
        }
        assert!(TaskRegistry::pending_tasks_by_epoch(3).is_empty());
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
            3,
        ));

        for name in [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ] {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 7,
                    model_name: BoundedVec::try_from(name.to_vec()).expect("model name"),
                    parameter_count: 100,
                    num_shards: 1,
                    model_hash: [7u8; 32],
                    min_train_steps: 10,
                    crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                    verification_profile: VerificationProfile::V1Norm,
                    sketch_config: None,
                    expected_round_cost: 0,
                    privacy_tier: PrivacyTier::SpotCheck,
                },
                BUDGET,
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 9,
                model_name: BoundedVec::try_from(b"later".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [9u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 8,
                model_name: BoundedVec::try_from(b"now".to_vec()).expect("model name"),
                parameter_count: 100,
                num_shards: 1,
                model_hash: [8u8; 32],
                min_train_steps: 10,
                crt_primes: BoundedVec::try_from(vec![61]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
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
fn epoch_observer_falls_back_to_previous_epoch_backlog() {
    // MED-8: the observer processes a bounded number of tasks per transition;
    // when the current epoch's index is empty it drains the previous epoch's
    // still-pending backlog so a lagging epoch cannot stall forever.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));
        for _ in 0..3 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(7),
                BUDGET,
            ));
        }

        // Epoch 7 transition: one task assigned, two still pending.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(7);
        assert_eq!(
            TaskRegistry::tasks(0).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(7).len(), 2);

        // Epoch 8 transition: index empty, so the observer drains epoch 7's
        // backlog by one more task.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(8);
        assert_eq!(
            TaskRegistry::tasks(1).expect("task exists").status,
            TaskStatus::Assigned
        );
        assert_eq!(
            TaskRegistry::tasks(2).expect("task exists").status,
            TaskStatus::Pending
        );
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(7).len(), 1);
    });
}

#[test]
fn signed_auto_assign_cannot_schedule_future_epoch() {
    // LOW-11: an arbitrary signed account may only crank the current or an
    // already-expired epoch, never a future one.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(9),
            BUDGET,
        ));

        // Observer has reached epoch 7.
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(7);
        assert_noop!(
            TaskRegistry::auto_assign_epoch_tasks(RuntimeOrigin::signed(1), 9, 1),
            crate::Error::<Test>::EpochNotCurrent
        );

        // The current epoch is allowed (even though its index is empty here).
        assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
            RuntimeOrigin::signed(1),
            7,
            1,
        ));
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
            RuntimeOrigin::signed(CREATOR),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: PrivacyTier::SpotCheck,
            },
            BUDGET,
        ));

        // Pending (not yet assigned) tasks cannot advance.
        assert_noop!(
            TaskRegistry::advance_task_epoch_unchecked(0),
            crate::Error::<Test>::TaskNotAssignable,
        );

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_eq!(TaskRegistry::advance_task_epoch_unchecked(0).unwrap(), 2);
        assert_eq!(TaskRegistry::tasks(0).unwrap().epoch, 2);

        request_and_complete_task(RuntimeOrigin::root(), 0);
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

// NOTE(M2): the round-anchoring tests (record_round / rotate_aggregator /
// selected_aggregator) moved to chain/pallets/aggregation/src/tests.rs with
// the round state machine. Aggregator bonding stays here.
#[test]
fn bond_aggregator_reserves_named_bond_once() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        assert_noop!(
            TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9), None),
            crate::Error::<Test>::AggregatorAlreadyBonded,
        );
        assert_eq!(pallet_balances::Pallet::<Test>::reserved_balance(9), 5_000);
        assert_eq!(TaskRegistry::aggregator_bonds(9), Some(5_000));
        assert_eq!(TaskRegistry::aggregator_list().to_vec(), vec![9]);

        // An unfunded account cannot bond. Account 200 is outside the funded
        // genesis range.
        assert_noop!(
            TaskRegistry::bond_aggregator(RuntimeOrigin::signed(200), None),
            crate::Error::<Test>::InsufficientBond,
        );
    });
}

#[test]
fn aggregator_endpoint_set_and_get() {
    new_test_ext().execute_with(|| {
        // Endpoint may be advertised at bonding time…
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            Some(b"agg-a:8080".to_vec()),
        ));
        assert_eq!(
            TaskRegistry::aggregator_endpoints(9).map(|endpoint| endpoint.to_vec()),
            Some(b"agg-a:8080".to_vec()),
        );

        // …and updated later with the dedicated extrinsic.
        assert_ok!(TaskRegistry::set_aggregator_endpoint(
            RuntimeOrigin::signed(9),
            b"agg-a.internal:9090".to_vec(),
        ));
        assert_eq!(
            TaskRegistry::aggregator_endpoints(9).map(|endpoint| endpoint.to_vec()),
            Some(b"agg-a.internal:9090".to_vec()),
        );

        // Unbonded accounts cannot advertise.
        assert_noop!(
            TaskRegistry::set_aggregator_endpoint(RuntimeOrigin::signed(10), b"x:1".to_vec()),
            crate::Error::<Test>::NotBondedAggregator,
        );
        // Oversized endpoints are rejected in both paths.
        assert_noop!(
            TaskRegistry::set_aggregator_endpoint(RuntimeOrigin::signed(9), vec![b'a'; 129]),
            crate::Error::<Test>::EndpointTooLong,
        );
        assert_noop!(
            TaskRegistry::bond_aggregator(RuntimeOrigin::signed(10), Some(vec![b'a'; 129])),
            crate::Error::<Test>::EndpointTooLong,
        );
        // Bonding without an endpoint stores none.
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(10),
            None
        ));
        assert!(TaskRegistry::aggregator_endpoints(10).is_none());
    });
}

#[test]
fn slash_aggregator_bond_and_evict() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(10),
            None
        ));

        // 30% of the 5_000 bond is slashed from the named reserve.
        let slashed = TaskRegistry::slash_aggregator_bond(&9, 3_000);
        assert_eq!(slashed, 1_500);
        assert_eq!(TaskRegistry::aggregator_bonds(9), Some(3_500));
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::AGGREGATOR_RESERVE_ID, &9),
            3_500
        );

        // Slashing tracks the REMAINING bond (2% of 3_500 = 70).
        assert_eq!(TaskRegistry::slash_aggregator_bond(&9, 200), 70);
        assert_eq!(TaskRegistry::aggregator_bonds(9), Some(3_430));

        // Unbonded accounts slash to zero (no-op).
        assert_eq!(TaskRegistry::slash_aggregator_bond(&99, 3_000), 0);

        // Eviction removes only the registry entry; bond record and reserve
        // remain.
        TaskRegistry::evict_aggregator(&9);
        assert_eq!(TaskRegistry::aggregator_list().to_vec(), vec![10]);
        assert_eq!(TaskRegistry::aggregator_bonds(9), Some(3_430));
        // Evicting a non-listed account is a silent no-op.
        TaskRegistry::evict_aggregator(&9);
        assert_eq!(TaskRegistry::aggregator_list().to_vec(), vec![10]);
    });
}

fn default_task_params(
    epoch: u32,
) -> CreateTaskParams<BoundedVec<u8, ConstU32<32>>, BoundedVec<u64, ConstU32<8>>> {
    CreateTaskParams {
        task_profile: Default::default(),
        epoch,
        model_name: BoundedVec::try_from(b"escrow".to_vec()).expect("model name"),
        parameter_count: 1_000,
        num_shards: 1,
        model_hash: [5u8; 32],
        min_train_steps: 10,
        crt_primes: BoundedVec::try_from(vec![59]).expect("crt primes"),
        verification_profile: VerificationProfile::V1Norm,
        sketch_config: None,
        expected_round_cost: 0,
        privacy_tier: PrivacyTier::SpotCheck,
    }
}

#[test]
fn task_minimum_steps_cannot_raise_the_hard_cap() {
    new_test_ext().execute_with(|| {
        for steps in [0, 501, u32::MAX] {
            let mut params = default_task_params(1);
            params.min_train_steps = steps;
            assert_noop!(
                TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET),
                crate::Error::<Test>::InvalidMinTrainSteps
            );
        }
        let mut params = default_task_params(1);
        params.min_train_steps = 500;
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            params,
            BUDGET
        ));
    });
}

#[test]
fn task_budget_requires_whole_reward_units() {
    new_test_ext().execute_with(|| {
        TestMaxReward::set(100);
        for budget in [0, BUDGET + 1, BUDGET + 99] {
            assert_noop!(
                TaskRegistry::create_task(
                    RuntimeOrigin::signed(CREATOR),
                    default_task_params(1),
                    budget
                ),
                crate::Error::<Test>::InsufficientRewardBudget
            );
        }
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        TestMaxReward::set(0);
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET
            ),
            crate::Error::<Test>::InsufficientRewardBudget
        );
        TestMaxReward::set(1);
    });
}

#[test]
fn passing_audits_reach_full_reliability_and_failures_keep_floor_rounding() {
    new_test_ext().execute_with(|| {
        for _ in 0..100 {
            TaskRegistry::note_worker_audit(&1, true);
        }
        assert_eq!(crate::WorkerReliability::<Test>::get(1), Some(10_000));
        TaskRegistry::note_worker_audit(&1, true);
        assert_eq!(crate::WorkerReliability::<Test>::get(1), Some(10_000));
        TaskRegistry::note_worker_audit(&1, false);
        assert_eq!(crate::WorkerReliability::<Test>::get(1), Some(8_750));
        crate::WorkerReliability::<Test>::insert(1, 9_993);
        TaskRegistry::note_worker_audit(&1, false);
        assert_eq!(crate::WorkerReliability::<Test>::get(1), Some(8_743));
        crate::WorkerReliability::<Test>::insert(1, 0);
        TaskRegistry::note_worker_audit(&1, false);
        assert_eq!(crate::WorkerReliability::<Test>::get(1), Some(0));
    });
}

#[test]
fn no_reward_tasks_and_escrow_survive_reward_halt() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), default_task_params(1), 0),
            crate::Error::<Test>::InsufficientRewardBudget
        );
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET
        ));
        RewardsActive::set(false);
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET
            ),
            crate::Error::<Test>::RewardBearingTasksHalted
        );
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 100), 0);
        assert_eq!(TaskRegistry::task_reward_escrow(0), BUDGET);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            0
        ));
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 1));
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 1);
        assert_eq!(
            TaskRegistry::tasks(1).unwrap().status,
            TaskStatus::Completed
        );
        RewardsActive::set(true);
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 100), 100);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET
        ));
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), default_task_params(1), 0),
            crate::Error::<Test>::InsufficientRewardBudget
        );
    });
}

#[test]
fn create_task_escrows_reward_budget_from_creator() {
    new_test_ext().execute_with(|| {
        let free_before = pallet_balances::Pallet::<Test>::free_balance(CREATOR);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // Budget is reserved (not spent) at creation and tracked per task.
        assert_eq!(
            pallet_balances::Pallet::<Test>::reserved_balance(CREATOR),
            BUDGET
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(CREATOR),
            free_before - BUDGET
        );
        assert_eq!(TaskRegistry::task_reward_escrow(0), BUDGET);
        assert_eq!(TaskRegistry::task_creators(0), Some(CREATOR));
        assert_eq!(TaskRegistry::creator_reward_escrow_total(CREATOR), BUDGET);

        // Root can no longer create tasks: task creation is a funded,
        // permissionless operation.
        assert!(
            TaskRegistry::create_task(RuntimeOrigin::root(), default_task_params(1), BUDGET)
                .is_err()
        );

        // A budget below the protocol minimum is rejected.
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET - 1,
            ),
            crate::Error::<Test>::InsufficientRewardBudget,
        );

        // A creator who cannot fund the escrow is rejected. Account 200 is
        // outside the funded genesis range.
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(200), default_task_params(1), BUDGET),
            crate::Error::<Test>::InsufficientRewardBudget,
        );
    });
}

#[test]
fn active_task_count_migration_is_batched_across_blocks() {
    // Codex P1: seeding ActiveTaskCount must not walk the whole Tasks map
    // in a single upgrade block. Tests use a 2-key batch so five tasks
    // take three hooks to finish.
    new_test_ext().execute_with(|| {
        use frame_support::traits::{Hooks, StorageVersion};
        use frame_support::weights::Weight;

        for _ in 0..5 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ));
        }
        assert_eq!(TaskRegistry::active_task_count(), 5);

        StorageVersion::new(0).put::<TaskRegistry>();
        crate::ActiveTaskCount::<Test>::kill();
        assert_eq!(TaskRegistry::active_task_count(), 0);

        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(0)
        );

        let _ = <TaskRegistry as Hooks<u64>>::on_initialize(1);
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(0)
        );

        let _ = <TaskRegistry as Hooks<u64>>::on_initialize(2);
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(1)
        );
        assert_eq!(TaskRegistry::active_task_count(), 5);
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET
            ),
            crate::Error::<Test>::StorageMigrationInProgress
        );
        assert!(<TaskRegistry as Hooks<u64>>::on_initialize(3).ref_time() > 0);
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(2)
        );
        // The idle hook pays one RocksDB read (25 µs), one µs for
        // the marker check and its proof. There is no further backfill.
        for block in 4..=5 {
            assert_eq!(
                <TaskRegistry as Hooks<u64>>::on_initialize(block),
                Weight::from_parts(26_000_000, 4_096)
            );
            assert_eq!(TaskRegistry::active_task_count(), 5);
            assert!(!crate::AssignmentMigrateCursor::<Test>::exists());
        }
    });
}

#[test]
fn create_and_complete_are_gated_during_active_task_migration() {
    // Codex P1: a live create/complete during the multi-block walk must
    // not mutate ActiveTaskCount that the final put(tally) would overwrite.
    new_test_ext().execute_with(|| {
        use frame_support::traits::{Hooks, StorageVersion};

        for _ in 0..5 {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ));
        }
        StorageVersion::new(0).put::<TaskRegistry>();
        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(0)
        );
        assert!(crate::ActiveTaskMigrateCursor::<Test>::get().is_some());
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                default_task_params(1),
                BUDGET,
            ),
            crate::Error::<Test>::StorageMigrationInProgress,
        );
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(CREATOR), 0),
            crate::Error::<Test>::StorageMigrationInProgress,
        );
    });
}

#[test]
fn draw_task_reward_moves_escrow_into_beneficiary_without_changing_issuance() {
    new_test_ext().execute_with(|| {
        let issuance_before = pallet_balances::Pallet::<Test>::total_issuance();
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // The beneficiary starts dead. Resolving the negative imbalance both
        // creates it and preserves issuance; this is a transfer, not a burn.
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(REWARD_POT), 0);
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 400), 400);
        assert_eq!(TaskRegistry::task_reward_escrow(0), BUDGET - 400);
        assert_eq!(
            pallet_balances::Pallet::<Test>::reserved_balance(CREATOR),
            BUDGET - 400
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(REWARD_POT),
            400
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::total_issuance(),
            issuance_before
        );

        // Draw more than remains: clamped to the remaining escrow.
        assert_eq!(
            TaskRegistry::draw_task_reward(0, &REWARD_POT, BUDGET),
            BUDGET - 400,
        );
        assert_eq!(TaskRegistry::task_reward_escrow(0), 0);
        assert_eq!(
            pallet_balances::Pallet::<Test>::reserved_balance(CREATOR),
            0
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(REWARD_POT),
            BUDGET,
        );
        assert_eq!(
            pallet_balances::Pallet::<Test>::total_issuance(),
            issuance_before
        );

        // Exhausted escrow / unknown tasks draw nothing.
        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, 1), 0);
        assert_eq!(TaskRegistry::draw_task_reward(99, &REWARD_POT, 1), 0);
    });
}

#[test]
fn draw_task_reward_fails_closed_when_creator_reserve_and_ledgers_diverge() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // Simulate a pre-existing slash/corrupt legacy ledger. The aggregate
        // creator invariant must stop the draw entirely; accepting a partial
        // slash could consume reserve backing owned by a sibling task.
        let (imbalance, remainder) =
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::slash_reserved_named(&crate::TASK_RESERVE_ID, &CREATOR, 1);
        assert_eq!(remainder, 0);
        drop(imbalance);

        assert_eq!(TaskRegistry::draw_task_reward(0, &REWARD_POT, BUDGET), 0);
        assert_eq!(TaskRegistry::task_reward_escrow(0), BUDGET);
        assert_eq!(TaskRegistry::creator_reward_escrow_total(CREATOR), BUDGET);
        assert_eq!(pallet_balances::Pallet::<Test>::free_balance(REWARD_POT), 0,);
        assert_eq!(
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::reserved_balance_named(&crate::TASK_RESERVE_ID, &CREATOR),
            BUDGET - 1,
        );
    });
}

#[test]
fn creator_requests_completion_and_any_signer_can_finalize_only_after_drain() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));

        // Only the creator (or Root) may assign or announce completion.
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::signed(7), 0),
            crate::Error::<Test>::NotTaskOwner,
        );
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 0));
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::TaskCompletionNotRequested,
        );
        assert_noop!(
            TaskRegistry::request_task_completion(RuntimeOrigin::signed(7), 0),
            crate::Error::<Test>::NotTaskOwner,
        );
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            0,
        ));
        assert_noop!(
            TaskRegistry::request_task_completion(RuntimeOrigin::signed(CREATOR), 0),
            crate::Error::<Test>::TaskCompletionAlreadyRequested,
        );
        COMPLETION_REQUESTS_OBSERVED.with(|values| {
            assert_eq!(values.borrow().as_slice(), &[(0, 1)]);
        });
        assert!(!TaskRegistry::task_accepts_new_work(0));

        // Finalization is a permissionless crank but cannot bypass time or
        // cross-pallet drain state; the refund beneficiary remains CREATOR.
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            crate::Error::<Test>::TaskCompletionDelayActive,
        );
        let ready = TaskRegistry::task_completion_request(0)
            .expect("completion request")
            .complete_after;
        System::set_block_number(ready);
        COMPLETION_DRAINED.with(|value| *value.borrow_mut() = false);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            crate::Error::<Test>::TaskCompletionInFlight,
        );
        COMPLETION_DRAINED.with(|value| *value.borrow_mut() = true);
        assert_ok!(TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0));
        COMPLETIONS_OBSERVED.with(|values| {
            assert_eq!(values.borrow().as_slice(), &[(0, 1)]);
        });
        assert_eq!(
            pallet_balances::Pallet::<Test>::reserved_balance(CREATOR),
            0
        );
    });
}

#[test]
fn completion_request_rolls_back_when_the_drain_snapshot_cannot_be_created() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            16,
            1_000,
            9_900,
            1,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(3),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        COMPLETION_OBSERVER_REJECTS.with(|value| *value.borrow_mut() = true);
        assert_noop!(
            TaskRegistry::request_task_completion(RuntimeOrigin::signed(CREATOR), 0),
            crate::Error::<Test>::TaskCompletionInFlight,
        );
        assert!(TaskRegistry::task_completion_request(0).is_none());
        assert!(TaskRegistry::task_accepts_new_work(0));
        COMPLETION_REQUESTS_OBSERVED.with(|values| assert!(values.borrow().is_empty()));
    });
}

#[test]
fn pallet_rejects_weak_v2_sketch_parameters() {
    // M3 admission bounds (docs/V2_DESIGN.md "Sketch parameter admission"):
    // P_miss(f) <= (1 - f)^min(sketch_dim, vector_len) demands sketch_dim in
    // [MIN_V2_SKETCH_DIM, MAX_V2_SKETCH_DIM] and an opening budget covering
    // the sketch audit.
    new_test_ext().execute_with(|| {
        let base = v2_sketch_config();
        let weak_configs = [
            SketchConfig {
                sketch_dim: crate::MIN_V2_SKETCH_DIM - 1,
                opened_coords_per_round: 128,
                ..base
            },
            SketchConfig {
                sketch_dim: crate::MAX_V2_SKETCH_DIM + 1,
                opened_coords_per_round: crate::MAX_V2_SKETCH_DIM + 1,
                ..base
            },
            // Opening budget below the sketch audit width.
            SketchConfig {
                sketch_dim: 128,
                opened_coords_per_round: 127,
                ..base
            },
            SketchConfig {
                opened_coords_per_round: crate::MAX_V2_OPENED_COORDS + 1,
                ..base
            },
        ];
        for config in weak_configs {
            assert_noop!(
                TaskRegistry::create_task(
                    RuntimeOrigin::signed(CREATOR),
                    CreateTaskParams {
                        task_profile: Default::default(),
                        epoch: 5,
                        model_name: BoundedVec::try_from(b"v2-gpt".to_vec()).expect("model name"),
                        parameter_count: 1_000_000,
                        num_shards: 2,
                        model_hash: [4u8; 32],
                        min_train_steps: 50,
                        crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
                        verification_profile: VerificationProfile::V2Sketch,
                        sketch_config: Some(config),
                        expected_round_cost: 0,
                        privacy_tier: PrivacyTier::SpotCheck,
                    },
                    BUDGET,
                ),
                crate::Error::<Test>::InvalidSketchConfig
            );
        }
    });
}

#[test]
fn task_profile_defaults_and_experimental_profile_is_stored_and_flagged() {
    use crate::TaskProfile;

    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(1);
        // Default profile: HorizontalAdapterFL, no experimental event.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(5),
            BUDGET,
        ));
        let task = TaskRegistry::tasks(0).expect("task stored");
        assert_eq!(task.task_profile, TaskProfile::HorizontalAdapterFL);
        assert!(
            !frame_system::Pallet::<Test>::events()
                .iter()
                .any(|record| matches!(
                    record.event,
                    RuntimeEvent::TaskRegistry(crate::Event::ExperimentalTaskProfile { .. })
                ))
        );

        // Experimental profile: stored and loudly flagged by event.
        let mut params = default_task_params(6);
        params.task_profile = TaskProfile::ModelParallelExperimental;
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            params,
            BUDGET,
        ));
        let task = TaskRegistry::tasks(1).expect("task stored");
        assert_eq!(task.task_profile, TaskProfile::ModelParallelExperimental);
        assert!(
            frame_system::Pallet::<Test>::events()
                .iter()
                .any(|record| matches!(
                    record.event,
                    RuntimeEvent::TaskRegistry(crate::Event::ExperimentalTaskProfile {
                        task_id: 1
                    })
                ))
        );
    });
}

// === Unbonding delay (A2 of docs/PRODUCTION_READINESS.md) =================

fn named_worker_reserve(who: u64) -> u128 {
    <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<u64>>::reserved_balance_named(
        &crate::WORKER_RESERVE_ID,
        &who,
    )
}

fn named_aggregator_reserve(who: u64) -> u128 {
    <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<u64>>::reserved_balance_named(
        &crate::AGGREGATOR_RESERVE_ID,
        &who,
    )
}

#[test]
fn zero_delay_deregistration_unreserves_immediately() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        assert!(named_worker_reserve(1) > 0);
        // UnbondingDelay defaults to DefaultUnbondingDelayBlocks = 0.
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        assert_eq!(named_worker_reserve(1), 0);
        assert!(crate::PendingWorkerUnbonds::<Test>::get(1).is_none());
    });
}

#[test]
fn delayed_deregistration_keeps_bond_reserved_until_claim() {
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(10);
        crate::UnbondingDelay::<Test>::put(100u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(1);
        assert!(bond > 0);

        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        // Out of active service immediately...
        assert!(!crate::WorkerCapabilities::<Test>::contains_key(1));
        // ...but the bond is STILL reserved (and thus still slashable).
        assert_eq!(named_worker_reserve(1), bond);
        assert_eq!(crate::PendingWorkerUnbonds::<Test>::get(1), Some(110));

        // Early claim is rejected.
        frame_system::Pallet::<Test>::set_block_number(109);
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::UnbondingDelayActive
        );

        // Matured claim releases whatever slashing left.
        frame_system::Pallet::<Test>::set_block_number(110);
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            1
        )));
        assert_eq!(named_worker_reserve(1), 0);
        assert!(crate::PendingWorkerUnbonds::<Test>::get(1).is_none());
        // No double-claim.
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::NoPendingUnbond
        );
    });
}

#[test]
fn slash_worker_bond_burns_a_fraction_of_the_named_reserve() {
    // spec 47: fl-pow's attributable audit-reveal miss calls this helper.
    // Each hit takes `bps` of the REMAINING reserve, so repeated misses
    // converge on the bond without overshooting; unbonded accounts yield
    // zero rather than an error the caller would have to special-case.
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(1);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(1);
        assert!(bond > 0);

        let first = TaskRegistry::slash_worker_bond(&1, 500);
        assert_eq!(first, bond / 20);
        assert_eq!(named_worker_reserve(1), bond - first);

        let second = TaskRegistry::slash_worker_bond(&1, 500);
        // 5% of the remainder, floored: (bond - first) * 500 / 10_000.
        assert_eq!(second, (bond - first) / 20);
        assert_eq!(named_worker_reserve(1), bond - first - second);
        assert!(
            frame_system::Pallet::<Test>::events()
                .iter()
                .any(|record| matches!(
                    record.event,
                    RuntimeEvent::TaskRegistry(crate::Event::WorkerBondSlashed { account: 1, .. })
                ))
        );

        // Never bonded: a miss still returns cleanly with nothing to burn.
        assert_eq!(TaskRegistry::slash_worker_bond(&2, 500), 0);
        // A zero-bps call is a no-op, not a rounding error.
        assert_eq!(TaskRegistry::slash_worker_bond(&1, 0), 0);
        assert_eq!(named_worker_reserve(1), bond - first - second);
    });
}

#[test]
fn slash_worker_bond_still_reaches_a_worker_waiting_out_its_unbond() {
    // Same posture as `slash_verifier_bond`: the reserve survives
    // deregistration until the matured claim, so a worker cannot dodge an
    // attributable-miss slash by unbonding inside the audit window.
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(10);
        crate::UnbondingDelay::<Test>::put(100u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(1);
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        assert_eq!(named_worker_reserve(1), bond);

        let slashed = TaskRegistry::slash_worker_bond(&1, 500);
        assert_eq!(slashed, bond / 20);
        assert_eq!(named_worker_reserve(1), bond - slashed);

        frame_system::Pallet::<Test>::set_block_number(110);
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            1
        )));
        assert_eq!(named_worker_reserve(1), 0);
    });
}

#[test]
fn slash_during_unbonding_window_reduces_the_claim() {
    new_test_ext().execute_with(|| {
        crate::UnbondingDelay::<Test>::put(50u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(2),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(2);
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(2)));

        // A late-landing audit slashes the still-reserved bond mid-window —
        // the exact scenario instant unreserve made impossible to enforce.
        let slashed = bond / 2;
        let (_imbalance, _remainder) =
            <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
                u64,
            >>::slash_reserved_named(&crate::WORKER_RESERVE_ID, &2, slashed);
        assert_eq!(named_worker_reserve(2), bond - slashed);

        frame_system::Pallet::<Test>::set_block_number(51);
        let free_before = pallet_balances::Pallet::<Test>::free_balance(2);
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            2
        )));
        assert_eq!(
            pallet_balances::Pallet::<Test>::free_balance(2),
            free_before + (bond - slashed)
        );
    });
}

#[test]
fn reregistration_during_unbonding_cancels_the_pending_unbond() {
    new_test_ext().execute_with(|| {
        crate::UnbondingDelay::<Test>::put(50u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(3),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(3);
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(3)));
        assert!(crate::PendingWorkerUnbonds::<Test>::get(3).is_some());

        // Re-register: the pending unbond is cancelled, the SAME reserve is
        // kept (no double-reserve).
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(3),
            80,
            5_000,
            9_000,
            2
        ));
        assert!(crate::PendingWorkerUnbonds::<Test>::get(3).is_none());
        assert_eq!(named_worker_reserve(3), bond);
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(3)),
            crate::Error::<Test>::NoPendingUnbond
        );
    });
}

#[test]
fn aggregator_unbond_leaves_election_now_and_releases_after_delay() {
    new_test_ext().execute_with(|| {
        crate::UnbondingDelay::<Test>::put(40u64);
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            Some(b"agg:8080".to_vec())
        ));
        let bond = named_aggregator_reserve(9);
        assert!(bond > 0);
        assert!(crate::AggregatorList::<Test>::get().contains(&9));

        assert_ok!(TaskRegistry::unbond_aggregator(RuntimeOrigin::signed(9)));
        // Out of leader election and endpoint discovery immediately...
        assert!(!crate::AggregatorList::<Test>::get().contains(&9));
        assert!(crate::AggregatorEndpoints::<Test>::get(9).is_none());
        // ...bond record + reserve stay slashable through the window.
        assert!(crate::AggregatorBonds::<Test>::contains_key(9));
        assert_eq!(named_aggregator_reserve(9), bond);
        assert_noop!(
            TaskRegistry::unbond_aggregator(RuntimeOrigin::signed(9)),
            crate::Error::<Test>::UnbondAlreadyPending
        );

        assert_noop!(
            TaskRegistry::claim_unbonded_aggregator(RuntimeOrigin::signed(9)),
            crate::Error::<Test>::UnbondingDelayActive
        );
        frame_system::Pallet::<Test>::set_block_number(40);
        assert_ok!(TaskRegistry::claim_unbonded_aggregator(
            RuntimeOrigin::signed(9)
        ));
        assert_eq!(named_aggregator_reserve(9), 0);
        assert!(!crate::AggregatorBonds::<Test>::contains_key(9));
    });
}

#[test]
fn aggregator_rebond_during_unbonding_cancels_and_rejoins() {
    new_test_ext().execute_with(|| {
        crate::UnbondingDelay::<Test>::put(40u64);
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        let bond = named_aggregator_reserve(9);
        assert_ok!(TaskRegistry::unbond_aggregator(RuntimeOrigin::signed(9)));

        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        assert!(crate::AggregatorList::<Test>::get().contains(&9));
        assert!(crate::PendingAggregatorUnbonds::<Test>::get(9).is_none());
        // Reserve unchanged — no double-bond.
        assert_eq!(named_aggregator_reserve(9), bond);
        // A bonded (non-unbonding) aggregator still cannot double-bond.
        assert_noop!(
            TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9), None),
            crate::Error::<Test>::AggregatorAlreadyBonded
        );
    });
}

#[test]
fn zero_delay_aggregator_unbond_releases_immediately() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        assert_ok!(TaskRegistry::unbond_aggregator(RuntimeOrigin::signed(9)));
        assert_eq!(named_aggregator_reserve(9), 0);
        assert!(!crate::AggregatorBonds::<Test>::contains_key(9));
        assert!(crate::PendingAggregatorUnbonds::<Test>::get(9).is_none());
    });
}

#[test]
fn verifier_bond_stays_slashable_through_a_zero_delay_unbond() {
    // P1 (docs/FLPOW_SECURITY.md) blocker B4: UnbondingDelay is 0 on the
    // runtime default and in every mock. A "release immediately" branch would
    // drop VerifierBonds at unbond time, after which the missed-reveal slash
    // finds nothing — skipping a reveal would be free. unbond_verifier
    // therefore ALWAYS parks the bond until the claim.
    new_test_ext().execute_with(|| {
        const VERIFIER: u64 = 42;
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(VERIFIER)));
        assert!(TaskRegistry::verifier_bonds(VERIFIER).is_some());
        assert_eq!(TaskRegistry::verifier_list().to_vec(), vec![VERIFIER]);

        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
            VERIFIER
        )));
        // Out of the sampling pool immediately...
        assert!(TaskRegistry::verifier_list().is_empty());
        // ...but the bond is still there, and still slashable.
        assert!(TaskRegistry::verifier_bonds(VERIFIER).is_some());
        let slashed = TaskRegistry::slash_verifier_bond(&VERIFIER, 2_000);
        assert!(slashed > 0, "a parked verifier bond must remain slashable");

        // The claim releases whatever slashing left.
        assert_ok!(TaskRegistry::claim_unbonded_verifier(
            RuntimeOrigin::signed(VERIFIER)
        ));
        assert!(TaskRegistry::verifier_bonds(VERIFIER).is_none());
        // Slashing an unbonded account is a no-op, not a panic.
        assert_eq!(TaskRegistry::slash_verifier_bond(&VERIFIER, 2_000), 0);
    });
}

#[test]
fn verifier_registry_is_independent_of_block_producers() {
    // The entire point of P1: bonding as a verifier neither requires nor
    // implies any role in block production, and re-bonding cancels a pending
    // unbond without double-reserving.
    new_test_ext().execute_with(|| {
        const VERIFIER: u64 = 43;
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(VERIFIER)));
        // Replenishment is idempotent when the reserve is already full.
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(VERIFIER)));
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
            VERIFIER
        )));
        // Re-bonding cancels the unbond and restores the pool entry.
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(VERIFIER)));
        assert!(TaskRegistry::pending_verifier_unbond(VERIFIER).is_none());
        assert_eq!(TaskRegistry::verifier_list().to_vec(), vec![VERIFIER]);

        assert_noop!(
            TaskRegistry::unbond_verifier(RuntimeOrigin::signed(99)),
            crate::Error::<Test>::NotBondedVerifier
        );
    });
}

// --- S2 dataset pre-commitment (docs/FLPOW_SECURITY.md) -----------------

/// Create a task, register `worker`, and assign it — `commit_task_dataset`
/// gates on assignment, and this repo has no "join task" step.
fn task_with_assigned_worker(worker: u64) -> crate::TaskId {
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(worker),
        16,
        1_000,
        5_000,
        1
    ));
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        default_task_params(1),
        BUDGET,
    ));
    let task_id = TaskRegistry::next_task_id() - 1;
    assert_ok!(TaskRegistry::assign_task(
        RuntimeOrigin::signed(CREATOR),
        task_id
    ));
    task_id
}

#[test]
fn dataset_commitment_takes_effect_only_from_the_next_epoch() {
    // THE property S2 exists for: a worker selected for audit must not be
    // able to publish a fabricated dataset that retroactively covers the
    // round it is being audited for.
    new_test_ext().execute_with(|| {
        const WORKER: u64 = 7;
        let task_id = task_with_assigned_worker(WORKER);
        let current_epoch = TaskRegistry::tasks(task_id).expect("task").epoch;

        assert_ok!(TaskRegistry::commit_task_dataset(
            RuntimeOrigin::signed(WORKER),
            task_id,
            [3u8; 32],
            128
        ));

        // The round already under way is NOT covered.
        assert!(TaskRegistry::dataset_commitment_at(task_id, &WORKER, current_epoch).is_none());
        assert_eq!(
            TaskRegistry::dataset_commitment_at(task_id, &WORKER, current_epoch + 1),
            Some(([3u8; 32], 128))
        );
    });
}

#[test]
fn dataset_commitment_is_immutable_for_the_task_lifetime() {
    new_test_ext().execute_with(|| {
        const WORKER: u64 = 8;
        let task_id = task_with_assigned_worker(WORKER);
        let base = TaskRegistry::tasks(task_id).expect("task").epoch;

        assert_ok!(TaskRegistry::commit_task_dataset(
            RuntimeOrigin::signed(WORKER),
            task_id,
            [1u8; 32],
            64
        ));
        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(task_id));

        // An exact retry is safe and idempotent.
        assert_ok!(TaskRegistry::commit_task_dataset(
            RuntimeOrigin::signed(WORKER),
            task_id,
            [1u8; 32],
            64
        ));
        // A changed root or claimed record count would erase the root an open
        // base audit or later fraud challenge still needs, so changed data must
        // use a new task.
        assert_noop!(
            TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(WORKER),
                task_id,
                [2u8; 32],
                96
            ),
            crate::Error::<Test>::DatasetCommitmentImmutable
        );
        assert_noop!(
            TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(WORKER),
                task_id,
                [1u8; 32],
                96
            ),
            crate::Error::<Test>::DatasetCommitmentImmutable
        );

        // The original root remains resolvable across later epochs and cannot
        // be pushed out of a depth-one history during the challenge window.
        assert_eq!(
            TaskRegistry::dataset_commitment_at(task_id, &WORKER, base + 1),
            Some(([1u8; 32], 64))
        );
        assert_eq!(
            TaskRegistry::dataset_commitment_at(task_id, &WORKER, base + 2),
            Some(([1u8; 32], 64))
        );
        // Nothing covers a round before the first commitment: `None` is
        // unauditable, so an off-chain verifier abstains as INCONCLUSIVE.
        assert!(TaskRegistry::dataset_commitment_at(task_id, &WORKER, base).is_none());
    });
}

#[test]
fn dataset_commitment_requires_a_live_assigned_worker() {
    new_test_ext().execute_with(|| {
        const WORKER: u64 = 9;
        const STRANGER: u64 = 10;
        let task_id = task_with_assigned_worker(WORKER);

        // Registered but never assigned to this task.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(STRANGER),
            16,
            1_000,
            5_000,
            1
        ));
        assert_noop!(
            TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(STRANGER),
                task_id,
                [4u8; 32],
                32
            ),
            crate::Error::<Test>::WorkerNotAssignedToTask
        );

        // Never registered at all.
        assert_noop!(
            TaskRegistry::commit_task_dataset(RuntimeOrigin::signed(77), task_id, [4u8; 32], 32),
            crate::Error::<Test>::WorkerNotRegistered
        );

        // Deactivated: an inactive worker trains nothing, so a commitment
        // from one is a configuration error.
        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(WORKER),
            false
        ));
        assert_noop!(
            TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(WORKER),
                task_id,
                [4u8; 32],
                32
            ),
            crate::Error::<Test>::WorkerInactive
        );
    });
}

#[test]
fn degenerate_dataset_commitments_are_rejected() {
    new_test_ext().execute_with(|| {
        const WORKER: u64 = 11;
        let task_id = task_with_assigned_worker(WORKER);
        // An all-zero root or an empty shard can answer no audit at all.
        assert_noop!(
            TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(WORKER),
                task_id,
                [0u8; 32],
                32
            ),
            crate::Error::<Test>::InvalidDatasetCommitment
        );
        assert_noop!(
            TaskRegistry::commit_task_dataset(RuntimeOrigin::signed(WORKER), task_id, [5u8; 32], 0),
            crate::Error::<Test>::InvalidDatasetCommitment
        );
        assert_noop!(
            TaskRegistry::commit_task_dataset(RuntimeOrigin::signed(WORKER), 999, [5u8; 32], 32),
            crate::Error::<Test>::TaskNotFound
        );
    });
}

// --- S8: the economic safety condition ----------------------------------

fn priced_params(
    cost: u128,
) -> CreateTaskParams<BoundedVec<u8, ConstU32<32>>, BoundedVec<u64, ConstU32<8>>> {
    let mut params = default_task_params(1);
    params.expected_round_cost = cost;
    params
}

#[test]
fn a_task_the_bond_cannot_deter_is_refused() {
    // S8: P_audit * f_slash * MinWorkerBond > lambda * C_round. With the
    // mock's bond 1_000, P 25%, f 10% and lambda 3.0, the deterrent is
    // 1_000 * 0.25 * 0.10 = 25 and the largest securable round costs
    // 25 / 3 = 8. Accepting a costlier task would mean running one where
    // cheating is positive-EV BY CONSTRUCTION, which no amount of later
    // auditing repairs.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            priced_params(8),
            BUDGET,
        ));
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), priced_params(9), BUDGET,),
            crate::Error::<Test>::InsufficientBondForRoundCost
        );
    });
}

#[test]
fn the_declared_round_cost_is_stored_for_later_audit() {
    // A check whose input is not recorded cannot be re-derived: without the
    // stored value nobody can confirm afterwards WHICH cost the task was
    // admitted against.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            priced_params(8),
            BUDGET,
        ));
        let task_id = TaskRegistry::next_task_id() - 1;
        assert_eq!(TaskRegistry::tasks(task_id).unwrap().expected_round_cost, 8);
    });
}

#[test]
fn an_unpriced_task_is_allowed_only_where_genesis_permits_it() {
    // The mock sets AllowUnpricedTasks = true (dev posture), so cost 0 is
    // accepted here — and `scripts/check_prod_spec.py` asserts production
    // genesis sets it false, because an unpriced task is one the bond cannot
    // be SHOWN to deter.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            priced_params(0),
            BUDGET,
        ));
    });
}

#[test]
fn the_safety_margin_is_a_strict_multiple_not_a_bare_comparison() {
    // lambda = 3.0 means the deterrent must EXCEED the cost threefold. A
    // cost equal to the raw deterrent (25) must fail; only cost <= 25/3
    // passes.
    new_test_ext().execute_with(|| {
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), priced_params(25), BUDGET,),
            crate::Error::<Test>::InsufficientBondForRoundCost
        );
    });
}

#[test]
fn economic_constants_match_the_live_parameters() {
    // The S8 check reads task-registry CONSTANTS that mirror parameters
    // living in other pallets. Silent drift would leave the check looking
    // enforced while comparing against numbers the network no longer uses,
    // which is worse than not having it.
    //
    // Mirrors: FlPow::AuditProbability and the rewards
    // `SlashReason::AuditFailure::base_bps()`. The mock uses the same values
    // as the runtime, so asserting them here pins both.
    use frame_support::traits::Get;
    assert_eq!(
        <<Test as crate::Config>::AuditProbabilityBps as Get<u16>>::get(),
        2_500,
        "must equal FlPow::AuditProbability (25%)",
    );
    assert_eq!(
        <<Test as crate::Config>::AuditFailureSlashBps as Get<u16>>::get(),
        1_000,
        "must equal SlashReason::AuditFailure::base_bps() (10%)",
    );
}

// --- S7: privacy tiers ---------------------------------------------------

#[test]
fn a_task_declaring_an_unenforceable_privacy_tier_is_refused() {
    // T2 promises no raw record leaves the silo; T3 promises that plus no
    // hardware trust. This chain has neither an attestation verifier nor a
    // ZK step verifier, so it can keep neither promise. Accepting the task
    // and running it as T1 anyway would be strictly worse than rejecting:
    // the creator would believe their data never leaves while the audit path
    // reveals records exactly as it does for T1.
    new_test_ext().execute_with(|| {
        for tier in [PrivacyTier::Enclave, PrivacyTier::ZeroKnowledge] {
            let mut params = default_task_params(1);
            params.privacy_tier = tier;
            assert_noop!(
                TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), params, BUDGET),
                crate::Error::<Test>::PrivacyTierUnsupported
            );
        }
    });
}

#[test]
fn the_default_tier_is_spot_check_and_is_stored_on_the_task() {
    // Workers must be able to read the tier BEFORE joining — that is the
    // entire point of making the trilemma choice an explicit field rather
    // than an unstated property of the deployment.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            default_task_params(1),
            BUDGET,
        ));
        let task = TaskRegistry::tasks(0).expect("task stored");
        assert_eq!(task.privacy_tier, PrivacyTier::SpotCheck);
    });
}

// ---------------------------------------------------------------------------
// ADR 0050: hardware-class-scoped assignment
// ---------------------------------------------------------------------------

const FINGERPRINT_A: [u8; 32] = [0xA1; 32];
const FINGERPRINT_B: [u8; 32] = [0xB2; 32];

fn fingerprints(values: &[[u8; 32]]) -> crate::RuntimeFingerprints {
    BoundedVec::try_from(values.to_vec()).expect("fingerprint bound")
}

fn create_two_shard_task() {
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        CreateTaskParams {
            task_profile: Default::default(),
            epoch: 5,
            model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
            parameter_count: 7_000_000_000,
            num_shards: 2,
            model_hash: [3u8; 32],
            min_train_steps: 50,
            crt_primes: BoundedVec::try_from(vec![59, 61]).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
            expected_round_cost: 0,
            privacy_tier: PrivacyTier::SpotCheck,
        },
        BUDGET,
    ));
}

fn register_single_shard_worker(who: u64) {
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(who),
        24,
        1_000,
        9_000,
        1,
    ));
}

#[test]
fn adr0050_assign_task_only_uses_workers_with_the_task_fingerprint() {
    new_test_ext().execute_with(|| {
        for who in [1, 2, 3] {
            register_single_shard_worker(who);
        }
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(1),
            fingerprints(&[FINGERPRINT_B, FINGERPRINT_A]),
        ));
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(2),
            fingerprints(&[FINGERPRINT_B]),
        ));
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(3),
            fingerprints(&[FINGERPRINT_A]),
        ));
        set_runtime_requirement(crate::TaskRuntimeRequirement::Fingerprint(FINGERPRINT_A));
        create_two_shard_task();

        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        let mut workers: Vec<u64> = TaskRegistry::task_assignments(0)
            .iter()
            .map(|assignment| assignment.worker_id)
            .collect();
        workers.sort();
        assert_eq!(workers, vec![1, 3]);
    });
}

#[test]
fn adr0050_too_few_matching_workers_is_not_a_partial_schedule() {
    new_test_ext().execute_with(|| {
        for who in [1, 2, 3] {
            register_single_shard_worker(who);
        }
        // Undeclared workers (2, 3) are not eligible: strict by design.
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(1),
            fingerprints(&[FINGERPRINT_A]),
        ));
        set_runtime_requirement(crate::TaskRuntimeRequirement::Fingerprint(FINGERPRINT_A));
        create_two_shard_task();

        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::NotEnoughWorkers
        );
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 8), 0);
        assert_eq!(
            TaskRegistry::tasks(0).expect("task").status,
            TaskStatus::Pending
        );
        assert!(TaskRegistry::task_assignments(0).is_empty());
    });
}

#[test]
fn adr0050_auto_assign_filters_by_fingerprint() {
    new_test_ext().execute_with(|| {
        for who in [1, 2, 3] {
            register_single_shard_worker(who);
        }
        for who in [2, 3] {
            assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&[FINGERPRINT_B]),
            ));
        }
        set_runtime_requirement(crate::TaskRuntimeRequirement::Fingerprint(FINGERPRINT_B));
        create_two_shard_task();

        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 8), 1);
        let mut workers: Vec<u64> = TaskRegistry::task_assignments(0)
            .iter()
            .map(|assignment| assignment.worker_id)
            .collect();
        workers.sort();
        assert_eq!(workers, vec![2, 3]);
    });
}

#[test]
fn adr0050_unresolvable_policy_keeps_the_task_pending() {
    new_test_ext().execute_with(|| {
        for who in [1, 2] {
            register_single_shard_worker(who);
        }
        set_runtime_requirement(crate::TaskRuntimeRequirement::Unresolvable);
        create_two_shard_task();

        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::root(), 0),
            crate::Error::<Test>::NotEnoughWorkers
        );
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 8), 0);
        assert_eq!(
            TaskRegistry::tasks(0).expect("task").status,
            TaskStatus::Pending
        );
    });
}

#[test]
fn adr0050_worker_fingerprints_validation_and_cleanup() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(1),
                fingerprints(&[FINGERPRINT_A]),
            ),
            crate::Error::<Test>::WorkerNotRegistered
        );
        register_single_shard_worker(1);
        assert_noop!(
            TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(1),
                fingerprints(&[[0u8; 32]]),
            ),
            crate::Error::<Test>::InvalidRuntimeFingerprint
        );
        assert_noop!(
            TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(1),
                fingerprints(&[FINGERPRINT_A, FINGERPRINT_A]),
            ),
            crate::Error::<Test>::DuplicateRuntimeFingerprint
        );

        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(1),
            fingerprints(&[FINGERPRINT_A]),
        ));
        assert_eq!(
            TaskRegistry::worker_runtime_fingerprints(1).into_inner(),
            vec![FINGERPRINT_A]
        );
        // Deactivation clears the declaration and blocks re-declaring.
        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(1),
            false
        ));
        assert!(TaskRegistry::worker_runtime_fingerprints(1).is_empty());
        assert_noop!(
            TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(1),
                fingerprints(&[FINGERPRINT_A]),
            ),
            crate::Error::<Test>::WorkerInactive
        );

        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(1),
            true
        ));
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(1),
            fingerprints(&[FINGERPRINT_B]),
        ));
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        assert!(TaskRegistry::worker_runtime_fingerprints(1).is_empty());
    });
}

#[test]
fn adr0050_verifier_fingerprints_require_pool_membership_and_clear_on_unbond() {
    new_test_ext().execute_with(|| {
        let verifier = 30u64;
        assert_noop!(
            TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(verifier),
                fingerprints(&[FINGERPRINT_A]),
            ),
            crate::Error::<Test>::NotBondedVerifier
        );
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(verifier)));
        assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
            RuntimeOrigin::signed(verifier),
            fingerprints(&[FINGERPRINT_A]),
        ));
        assert!(TaskRegistry::verifier_declares_fingerprint(
            &verifier,
            &FINGERPRINT_A
        ));
        assert!(!TaskRegistry::verifier_declares_fingerprint(
            &verifier,
            &FINGERPRINT_B
        ));

        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
            verifier
        )));
        assert!(!TaskRegistry::verifier_declares_fingerprint(
            &verifier,
            &FINGERPRINT_A
        ));
        // Waiting out the unbond is not pool membership.
        assert_noop!(
            TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(verifier),
                fingerprints(&[FINGERPRINT_A]),
            ),
            crate::Error::<Test>::NotBondedVerifier
        );
    });
}

#[test]
fn worker_unbond_claim_waits_for_outstanding_liability() {
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(10);
        crate::UnbondingDelay::<Test>::put(100u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(1);
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        frame_system::Pallet::<Test>::set_block_number(110);
        WORKER_LIABILITY.with(|value| value.set(true));
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::WorkerLiabilityOutstanding
        );
        assert_eq!(named_worker_reserve(1), bond);
        WORKER_LIABILITY.with(|value| value.set(false));
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            1
        )));
        assert_eq!(named_worker_reserve(1), 0);
    });
}

#[test]
fn zero_delay_deregister_parks_bond_while_liability_outstanding() {
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(10);
        crate::UnbondingDelay::<Test>::put(0u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_000,
            2
        ));
        let bond = named_worker_reserve(1);
        WORKER_LIABILITY.with(|value| value.set(true));
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        assert_eq!(named_worker_reserve(1), bond);
        assert_eq!(crate::PendingWorkerUnbonds::<Test>::get(1), Some(10));
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(1)),
            crate::Error::<Test>::WorkerLiabilityOutstanding
        );
        WORKER_LIABILITY.with(|value| value.set(false));
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            1
        )));
        assert_eq!(named_worker_reserve(1), 0);
    });
}

#[test]
fn security_reregister_preserves_reliability_and_restores_slashed_bond() {
    new_test_ext().execute_with(|| {
        register_single_shard_worker(1);
        TaskRegistry::note_worker_audit(&1, false);
        let penalized = crate::WorkerReliability::<Test>::get(1).unwrap();
        TaskRegistry::slash_worker_bond(&1, 5_000);
        assert!(!TaskRegistry::worker_bond_is_sufficient(&1));
        register_single_shard_worker(1);
        assert!(TaskRegistry::worker_bond_is_sufficient(&1));
        assert_eq!(
            crate::WorkerCapabilities::<Test>::get(1)
                .unwrap()
                .reliability_bps,
            penalized
        );
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        // A late audit is retained even while capabilities are absent.
        TaskRegistry::note_worker_audit(&1, false);
        let after_exit = crate::WorkerReliability::<Test>::get(1).unwrap();
        assert!(after_exit < penalized);
        register_single_shard_worker(1);
        assert_eq!(
            crate::WorkerCapabilities::<Test>::get(1)
                .unwrap()
                .reliability_bps,
            after_exit
        );
    });
}

#[test]
fn security_underbonded_verifier_is_ineligible_until_replenished() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(1)));
        assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
            RuntimeOrigin::signed(1),
            fingerprints(&[FINGERPRINT_A]),
        ));
        TaskRegistry::slash_verifier_bond(&1, 5_000);
        assert!(!TaskRegistry::verifier_declares_fingerprint(
            &1,
            &FINGERPRINT_A
        ));
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(1)));
        assert!(TaskRegistry::verifier_declares_fingerprint(
            &1,
            &FINGERPRINT_A
        ));
    });
}

frame_support::parameter_types! { pub static TestMaxReward: u128 = 1; }

#[test]
fn reward_only_cheating_is_rejected_and_overflow_fails_closed() {
    new_test_ext().execute_with(|| {
        TestMaxReward::set(12); // 3 * 0.75 * 12 = 27 exceeds expected penalty 25.
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), priced_params(1), BUDGET),
            crate::Error::<Test>::InsufficientBondForRoundCost
        );
        TestMaxReward::set(11);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            priced_params(1),
            BUDGET + 10
        ));
        TestMaxReward::set(u128::MAX);
        assert_noop!(
            TaskRegistry::create_task(RuntimeOrigin::signed(CREATOR), priced_params(1), BUDGET),
            crate::Error::<Test>::InsufficientBondForRoundCost
        );
        TestMaxReward::set(1);
        assert_noop!(
            TaskRegistry::create_task(
                RuntimeOrigin::signed(CREATOR),
                priced_params(u128::MAX),
                BUDGET
            ),
            crate::Error::<Test>::InsufficientBondForRoundCost
        );
    });
}

/// Spec 56 (ADR 0093): the index holds exactly what the old scan returned,
/// in the same order, for every fingerprint.
fn assert_index_matches_scan(keys: &[[u8; 32]]) {
    for key in keys {
        assert_eq!(
            TaskRegistry::eligible_verifiers(key),
            TaskRegistry::scan_eligible_verifiers(key),
            "fingerprint index diverged from the VerifierList scan"
        );
    }
}

const INDEX_KEYS: [[u8; 32]; 4] = [[0xA1; 32], [0xB2; 32], [0xC3; 32], [0xD4; 32]];

/// Spec 56 (ADR 0093): a long pseudo-random sequence of bond, unbond,
/// claim, slash and fingerprint changes never lets the index drift from the
/// scan. Slashes are made both while bonded and while the unbond is pending.
#[test]
fn verifier_fingerprint_index_matches_the_scan_after_every_change() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let mut state: u64 = 0x5EED_1DEA;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) % bound
        };
        for _ in 0..3_000 {
            let who = 20 + next(14);
            match next(7) {
                0 | 1 => {
                    let _ = TaskRegistry::bond_verifier(RuntimeOrigin::signed(who));
                }
                2 => {
                    let mask = next(16);
                    let chosen: Vec<[u8; 32]> = INDEX_KEYS
                        .iter()
                        .enumerate()
                        .filter(|(bit, _)| mask & (1 << bit) != 0)
                        .map(|(_, key)| *key)
                        .collect();
                    let _ = TaskRegistry::set_verifier_runtime_fingerprints(
                        RuntimeOrigin::signed(who),
                        fingerprints(&chosen),
                    );
                }
                3 => {
                    let _ = TaskRegistry::unbond_verifier(RuntimeOrigin::signed(who));
                }
                4 => {
                    let _ = TaskRegistry::claim_unbonded_verifier(RuntimeOrigin::signed(who));
                }
                5 => {
                    let bps = [0u32, 1, 500, 10_000][next(4) as usize];
                    let _ = TaskRegistry::slash_verifier_bond(&who, bps);
                }
                _ => {
                    let _ = TaskRegistry::set_verifier_runtime_fingerprints(
                        RuntimeOrigin::signed(who),
                        fingerprints(&[]),
                    );
                }
            }
            assert_index_matches_scan(&INDEX_KEYS);
        }
        // The walk actually exercised a populated index.
        assert!(
            INDEX_KEYS
                .iter()
                .any(|key| !TaskRegistry::eligible_verifiers(key).is_empty())
        );
    });
}

/// Spec 56 (ADR 0093): a verifier that declares a fingerprint late is put
/// where it stands in `VerifierList`, not at the end, so committee draws see
/// the same candidate order as before.
#[test]
fn verifier_fingerprint_index_keeps_verifier_list_order() {
    new_test_ext().execute_with(|| {
        for who in [31u64, 32, 33] {
            assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
        }
        for who in [33u64, 31, 32] {
            assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&[FINGERPRINT_A]),
            ));
        }
        assert_eq!(
            TaskRegistry::eligible_verifiers(&FINGERPRINT_A),
            vec![31, 32, 33]
        );

        // A slash below the minimum bond removes the verifier; topping the
        // bond back up returns it to its old place.
        TaskRegistry::slash_verifier_bond(&32, 100);
        assert_eq!(
            TaskRegistry::eligible_verifiers(&FINGERPRINT_A),
            vec![31, 33]
        );
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(32)));
        assert_eq!(
            TaskRegistry::eligible_verifiers(&FINGERPRINT_A),
            vec![31, 32, 33]
        );

        // Unbonding leaves every entry; the empty entry is deleted.
        for who in [31u64, 32, 33] {
            assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(who)));
        }
        assert!(crate::VerifiersByFingerprint::<Test>::get(FINGERPRINT_A).is_none());
        assert_index_matches_scan(&[FINGERPRINT_A]);
    });
}

/// Spec 56 (ADR 0093): the upgrade builds the index from a registry that
/// predates it, once, and the result equals the scan in order.
#[test]
fn verifier_fingerprint_index_is_built_once_on_upgrade() {
    use frame_support::traits::Hooks;
    new_test_ext().execute_with(|| {
        for who in 20u64..30 {
            assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
            let declared: Vec<[u8; 32]> = INDEX_KEYS
                .iter()
                .enumerate()
                .filter(|(bit, _)| !(who as usize + bit).is_multiple_of(3))
                .map(|(_, key)| *key)
                .collect();
            assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&declared),
            ));
        }
        TaskRegistry::slash_verifier_bond(&23, 100);
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(25)));
        let built: Vec<_> = INDEX_KEYS
            .iter()
            .map(TaskRegistry::eligible_verifiers)
            .collect();

        // Simulate a chain from before spec 56: no index, no marker.
        let _ = crate::VerifiersByFingerprint::<Test>::clear(u32::MAX, None);
        crate::VerifierFingerprintIndexBuilt::<Test>::kill();
        assert!(
            INDEX_KEYS
                .iter()
                .all(|key| TaskRegistry::eligible_verifiers(key).is_empty())
        );

        let weight = TaskRegistry::on_runtime_upgrade();
        assert!(weight.ref_time() > 0);
        assert!(crate::VerifierFingerprintIndexBuilt::<Test>::get());
        let rebuilt: Vec<_> = INDEX_KEYS
            .iter()
            .map(TaskRegistry::eligible_verifiers)
            .collect();
        assert_eq!(rebuilt, built);
        assert_index_matches_scan(&INDEX_KEYS);

        // A second upgrade only probes the markers. No index work is charged.
        crate::VerifiersByFingerprint::<Test>::remove(INDEX_KEYS[0]);
        let repeated = TaskRegistry::on_runtime_upgrade();
        assert!(weight.ref_time() > repeated.ref_time());
        assert!(crate::VerifiersByFingerprint::<Test>::get(INDEX_KEYS[0]).is_none());
    });
}

#[test]
fn full_fingerprint_pool_replacement_top_up_and_rebuild_match_scan() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let keys: Vec<_> = (1u8..=16).map(|i| [i; 32]).collect();
        for who in 20u64..84 {
            assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
            assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&keys[..8]),
            ));
        }
        assert_eq!(TaskRegistry::eligible_verifiers(&keys[0]).len(), 64);
        assert_index_matches_scan(&keys);
        for who in (20u64..84).rev() {
            assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&keys[8..]),
            ));
        }
        assert_index_matches_scan(&keys);
        TaskRegistry::slash_verifier_bond(&45, 100);
        assert_index_matches_scan(&keys);
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(45)));
        assert_index_matches_scan(&keys);
        let _ = TaskRegistry::rebuild_verifier_fingerprint_index();
        assert_index_matches_scan(&keys);
        assert_eq!(TaskRegistry::eligible_verifiers(&keys[15]).len(), 64);
    });
}

#[test]
fn impossible_index_overflow_rolls_back_the_whole_declaration() {
    new_test_ext().execute_with(|| {
        let who = 20u64;
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
        let full = frame_support::BoundedVec::<u64, ConstU32<64>>::try_from(
            (21u64..85).collect::<Vec<_>>(),
        )
        .unwrap();
        crate::VerifiersByFingerprint::<Test>::insert(INDEX_KEYS[1], full);
        assert_noop!(
            TaskRegistry::set_verifier_runtime_fingerprints(
                RuntimeOrigin::signed(who),
                fingerprints(&INDEX_KEYS[..2]),
            ),
            crate::Error::<Test>::TooManyVerifiers
        );
        assert!(TaskRegistry::eligible_verifiers(&INDEX_KEYS[0]).is_empty());
        assert!(crate::VerifierRuntimeFingerprints::<Test>::get(who).is_empty());
        let _ = TaskRegistry::rebuild_verifier_fingerprint_index();
        assert_index_matches_scan(&INDEX_KEYS);
    });
}
