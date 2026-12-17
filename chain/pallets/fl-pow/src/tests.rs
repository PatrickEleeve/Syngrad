use crate as flchain_fl_pow;

use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU16, ConstU32, ConstU64, ConstU128, Hooks},
};
use sp_runtime::{BuildStorage, Perbill, traits::SaturatedConversion};

use codec::Encode;
use flchain_task_registry::{
    CreateTaskParams, ModelSpec, SketchConfig, TaskStatus, TrainingTask, TrainingTaskData,
    VerificationProfile,
};

use crate::{
    AuditRequestData, AuditSelectionData, EpochSubmissionRange, GradientCommitment,
    GradientCommitmentData, PendingAudits, VectorCommitmentMetaData, VerificationContext,
    VerificationError, VrfOutputData, WorkerRecord, adjust_difficulty,
    audit_submission_context_hash, construct_vrf_input, derive_vrf_output, encode_vrf_proof,
    verify_commitment,
};
use sp_core::{
    Pair,
    crypto::{VrfPublic, VrfSecret},
    sr25519,
};

type Block = frame_system::mocking::MockBlock<Test>;

std::thread_local! {
    static TEST_MIN_WORKERS_PER_SHARD: std::cell::Cell<u32> = const { std::cell::Cell::new(1) };
}

pub struct TestMinWorkersPerShard;

impl frame_support::traits::Get<u32> for TestMinWorkersPerShard {
    fn get() -> u32 {
        TEST_MIN_WORKERS_PER_SHARD.with(|value| value.get())
    }
}

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        TaskRegistry: flchain_task_registry,
        FlPow: flchain_fl_pow,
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
    type ExistentialDeposit = frame_support::traits::ConstU128<1>;
    type ReserveIdentifier = [u8; 8];
    type MaxReserves = ConstU32<8>;
}

impl flchain_task_registry::Config for Test {
    type MaxTrainSteps = ConstU32<500>;
    type RewardsActive = frame_support::traits::ConstBool<true>;
    type MinVerifierBond = ConstU128<1_000>;
    type MaxVerifiers = ConstU32<64>;
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxActiveWorkers = ConstU32<80>;
    type MaxPendingTasksPerEpoch = ConstU32<64>;
    type MaxTasksPerAssignmentCall = ConstU32<2>;
    type MaxAssignmentsPerTask = ConstU32<80>;
    type MinWorkersPerShard = TestMinWorkersPerShard;
    type MaxActiveTasks = ConstU32<64>;
    type EpochProvider = ConstU32<0>;
    type TaskEpochObserver = ();
    type TaskCompletionGuard = ();
    type WorkerUnbondGuard = ();
    type VerifierUnbondGuard = TestVerifierUnbondGuard;
    type TaskRuntimeFingerprint = FlPow;
    type TaskCompletionObserver = ();
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<true>;
    type Currency = Balances;
    type WeightInfo = ();
    type MinWorkerBond = frame_support::traits::ConstU128<1_000>;
    type EconomicSafetyMarginX100 = ConstU32<300>;
    type AuditProbabilityBps = ConstU16<2_500>;
    type AuditFailureSlashBps = ConstU16<1_000>;
    type MaxRewardPerCommitment = frame_support::traits::ConstU128<1>;
    type AllowUnpricedTasks = frame_support::traits::ConstBool<true>;
    type MinAggregatorBond = frame_support::traits::ConstU128<5_000>;
    type DefaultUnbondingDelayBlocks = frame_support::traits::ConstU64<0>;
    type TaskCompletionCooldownBlocks = frame_support::traits::ConstU64<0>;
    type MaxCheckpointCidLen = frame_support::traits::ConstU32<96>;
    type MinTaskRewardBudget = frame_support::traits::ConstU128<10_000>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

/// Mock audit committee: accounts 90, 91 and 92.
pub struct TestCommittee;
impl crate::AuditCommitteeProvider<u64> for TestCommittee {
    fn is_member(who: &u64) -> bool {
        (90..90 + u64::from(TestBootstrapSeats::get())).contains(who)
    }
    fn member_count() -> u32 {
        TestBootstrapSeats::get()
    }
    fn members() -> Vec<u64> {
        (90..90 + u64::from(TestBootstrapSeats::get())).collect()
    }
}

parameter_types! {
    pub static TestBootstrapSeats: u32 = 3;
    pub TestAuditResolutionBudget: frame_support::weights::Weight =
        frame_support::weights::Weight::from_parts(1_000_000_000_000, u64::MAX);
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
}

impl crate::Config for Test {
    type MaxAuditCommittee = ConstU32<7>;
    type MaxChallengeCommittee = ConstU32<14>;
    type MinAuditCommitteeSize = ConstU32<3>;
    type AuditVoteDeadlineBlocks = ConstU32<20>;
    type AuditCommitPhaseBlocks = ConstU32<10>;
    type AuditedStepsPerRound = ConstU32<3>;
    type MaxCohortZX100 = ConstU32<350>;
    type CohortMadFloorBps = ConstU16<100>;
    type MinCohortSize = ConstU32<5>;
    type ChallengeWindowBlocks = ConstU32<50>;
    type ChallengeCommitteeMultiplier = ConstU32<2>;
    type MaxChallengeAttempts = ConstU32<2>;
    type FailedChallengeSlashBps = ConstU32<1_000>;
    type WrongVerdictSlashBps = ConstU32<2_000>;
    type MissedRevealSlashBps = ConstU32<500>;
    // spec 47: same 500bps the production runtime wires — half the audit
    // FAIL rate, so silence stays strictly cheaper than a proven fraud
    // verdict but is no longer free.
    type MissedAuditRevealSlashBps = ConstU32<1_000>;
    type MaxArchivedCommitmentEpochs = ConstU32<3>;
    type MaxTaskAuditEntries = ConstU32<320>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<80>;
    type MinTrainSteps = ConstU32<50>;
    type MaxTrainSteps = ConstU32<500>;
    type BlockTimeMs = ConstU64<3_000>;
    type TargetRoundTimeMs = ConstU64<30_000>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
    // Disabled by default for the general extrinsic-path tests; the dedicated
    // minimum-sigma tests exercise the gate via an explicit VerificationContext.
    type MinDpSigmaQuantized = ConstU64<0>;
    type MaxDpSigmaQuantized = ConstU64<5_000_000>;
    type MaxSamplesPerRound = ConstU32<1_000_000>;
    // spec 48: same 256-record per-step ceiling the production runtime wires
    // (the audit reveal budget `MAX_AUDIT_RECORDS_PER_ROUND`, ADR 0059).
    type MaxBatchSizePerStep = ConstU32<256>;
    type MaxVectorLen = ConstU32<2_000_000_000>;
    type WeightInfo = ();
    type AuditEntropyDelayBlocks = ConstU32<1>;
    type AuditResolutionBudget = TestAuditResolutionBudget;
    type MaxAuditSelectionLagBlocks = ConstU32<50>;
    type CommitmentObserver = ();
    type EmptyEpochCleanup = ();
    type AuditCommittee = TestCommittee;
    type MaxAuditVotes = ConstU32<32>;
    type PruneRetentionEpochs = ConstU32<2>;
    // Mock default disables the on-chain DP budget; the dedicated budget
    // tests enable it via the DpBudgetLimit storage override.
    type MaxDpBudgetMilli = ConstU64<0>;
    // spec 46: a short grace window keeps the skip tests cheap while still
    // exercising the not-yet-elapsed refusal.
    type EmptyEpochGraceBlocks = ConstU32<10>;
    type BatchProtocolVersion = ConstU32<14>;
    type LeafSignatureFilter = frame_support::traits::Everything;
    type MaxBatchLeaves = ConstU32<32>;
    type LeafSignature = sp_runtime::testing::TestSignature;
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = TestBatchHelper;
}

/// Mock leaf signatures: `TestSignature(signer, message)` verifies when both
/// match exactly.
#[cfg(feature = "runtime-benchmarks")]
pub struct TestBatchHelper;

#[cfg(feature = "runtime-benchmarks")]
impl crate::BatchBenchmarkHelper<u64, sp_runtime::testing::TestSignature> for TestBatchHelper {
    fn worker(index: u32) -> u64 {
        10_000 + u64::from(index)
    }
    fn sign(who: &u64, message: &[u8]) -> sp_runtime::testing::TestSignature {
        sp_runtime::testing::TestSignature(*who, message.to_vec())
    }
}

pub(crate) fn new_test_ext() -> sp_io::TestExternalities {
    TestBootstrapSeats::set(3);
    TEST_MIN_WORKERS_PER_SHARD.with(|value| value.set(1));
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    // Workers must afford the task-registry registration bond.
    pallet_balances::GenesisConfig::<Test> {
        balances: (1u64..=100).map(|a| (a, 1_000_000u128)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis");
    crate::GenesisConfig::<Test> {
        default_audit_policy: Some(crate::AuditExecutionPolicyData {
            epsilon_quantized: 8_000_000,
            epsilon_scale: 6,
            min_reexecuted_steps: 3,
            model_runtime_fingerprint: [1u8; 32],
            calibration_manifest_hash: [2u8; 32],
        }),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("fl-pow genesis");
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(<TaskRegistry as frame_support::traits::OnGenesis>::on_genesis);
    ext
}

#[test]
fn default_audit_policy_raw_storage_is_bare_scale_u32() {
    // OptionQuery controls the return value when the key is absent; it does
    // not wrap an inserted StorageValue in SCALE Option. The production raw
    // spec checker decodes this exact representation.
    new_test_ext().execute_with(|| {
        let key = crate::DefaultAuditPolicy::<Test>::hashed_key();
        assert_eq!(sp_io::storage::get(&key), Some(0u32.encode().into()));
    });
}

#[test]
fn payload_root_policy_defaults_to_explicit_dev_false() {
    new_test_ext().execute_with(|| {
        assert!(!FlPow::require_payload_root());
        let key = crate::RequirePayloadRoot::<Test>::hashed_key();
        assert_eq!(sp_io::storage::get(&key), Some(vec![0u8].into()));
    });
}

/// Shard layout for test tasks. Since spec 44 (ADR 0055) a task has no RSA
/// public parameters; tests only need distinct prime CRT entries, because
/// task-registry still validates the legacy `crt_primes` field.
struct TestShards {
    crt_primes: Vec<u64>,
}

impl TestShards {
    fn demo(num_shards: usize, _threshold: usize) -> Self {
        const SHARD_PRIMES: [u64; 12] = [59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107];
        Self {
            crt_primes: SHARD_PRIMES[..num_shards].to_vec(),
        }
    }
}

fn task(params: &TestShards) -> TrainingTask {
    TrainingTask {
        task_profile: Default::default(),
        id: 1,
        epoch: 4,
        model_hash: [3u8; 32],
        model: ModelSpec {
            name: b"gpt-7b".to_vec(),
            parameter_count: 7_000_000_000,
            num_shards: params.crt_primes.len() as u16,
            model_hash: [3u8; 32],
        },
        min_train_steps: 50,
        crt_primes: params.crt_primes.clone(),
        status: TaskStatus::Assigned,
        verification_profile: VerificationProfile::V1Norm,
        sketch_config: None,
        expected_round_cost: 0,
        privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
    }
}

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

fn test_vrf_keypair() -> sr25519::Pair {
    sr25519::Pair::from_seed(&[1u8; 32])
}

#[test]
fn submission_context_hash_matches_python_golden_vector() {
    let mut parent = [0u8; 32];
    for (index, byte) in parent.iter_mut().enumerate() {
        *byte = index as u8;
    }
    assert_eq!(
        audit_submission_context_hash(&parent, 42),
        [
            0x97, 0xe0, 0x0f, 0xfc, 0x96, 0x9a, 0x21, 0x29, 0xee, 0x2c, 0x14, 0xbe, 0x1d, 0xa1,
            0x77, 0x92, 0x10, 0x2b, 0xe2, 0x6e, 0xa3, 0x1c, 0x63, 0xf7, 0x19, 0x10, 0x5a, 0xc3,
            0xe6, 0xbd, 0xef, 0x35,
        ]
    );
}

fn make_vrf_output(
    pair: &sr25519::Pair,
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &[u8; 32],
) -> VrfOutputData {
    let input = construct_vrf_input(task_id, epoch, shard_index, block_hash);
    let signature = pair.vrf_sign(&input.clone().into_sign_data());
    encode_vrf_proof(&signature)
}

fn current_submission_context_hash() -> [u8; 32] {
    let parent_hash = frame_system::Pallet::<Test>::parent_hash();
    crate::audit_submission_context_hash(
        parent_hash.as_ref(),
        frame_system::Pallet::<Test>::block_number().saturated_into::<u64>(),
    )
}

fn encode_commitment(
    task: &TrainingTask,
    worker: Vec<u8>,
    shard_index: u16,
    num_steps: u32,
    vrf_output: VrfOutputData,
) -> GradientCommitment {
    GradientCommitmentData {
        worker,
        task_id: task.id,
        shard_index,
        epoch: task.epoch,
        num_samples: 128,
        num_steps,
        dp_sigma_quantized: 800_000,
        dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
        vrf_output,
        submitted_at: 99,
        model_hash: task.model_hash,
        verification_profile: task.verification_profile,
        update_root: [0u8; 32],
        masked_payload_hash: [0u8; 32],
        params_id: task
            .sketch_config
            .map(|config| config.params_id)
            .unwrap_or([0u8; 32]),
        vector_meta: None,
        dp_policy: None,
        transcript_meta: None,
    }
}

fn encode_bounded_commitment<Name, Primes>(
    task: &TrainingTaskData<Name, Primes>,
    worker: u64,
    shard_index: u16,
    num_steps: u32,
    vrf_output: VrfOutputData,
    submitted_at: u64,
) -> GradientCommitmentData<u64> {
    GradientCommitmentData {
        worker,
        task_id: task.id,
        shard_index,
        epoch: task.epoch,
        num_samples: 128,
        num_steps,
        dp_sigma_quantized: 800_000,
        dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
        vrf_output,
        submitted_at,
        model_hash: task.model_hash,
        verification_profile: task.verification_profile,
        update_root: [0u8; 32],
        masked_payload_hash: [0u8; 32],
        params_id: task
            .sketch_config
            .map(|config| config.params_id)
            .unwrap_or([0u8; 32]),
        vector_meta: None,
        dp_policy: None,
        transcript_meta: None,
    }
}

#[test]
fn commitment_verifies_for_valid_submission() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let block_hash = [9u8; 32]; // matches VerificationContext::default()
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &block_hash);
    let commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };

    let outcome = verify_commitment(&commitment, &task, &context).unwrap();
    assert!(outcome.audit_score.deconstruct() <= Perbill::one().deconstruct());
}

#[test]
fn full_audit_buffer_does_not_reject_an_honest_commitment() {
    // Historical pre-spec-39 regression: the no-baseline scheduling path ended
    // in `?`, so once a task's PendingAudits buffer filled, submit_commitment
    // REJECTED otherwise-valid commitments — one worker's undrained audit
    // queue denied service to everyone else on the task. Scheduling is now
    // best-effort: the commitment lands, and the dropped audit is visible as
    // an AuditDropped event.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let cap: u32 = 320; // mock MaxTaskAuditEntries
        for index in 0..cap {
            assert!(FlPow::schedule_audit(
                0,
                &(1_000u64 + index as u64),
                1,
                0,
                0,
                1
            ));
        }
        assert_eq!(FlPow::pending_audits(0).len() as u32, cap);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 1_000), 1);

        // The buffer is full: a further schedule fails softly and is visible.
        assert!(!FlPow::schedule_audit(0, &7777u64, 1, 0, 0, 1));
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 7777), 0);
        let dropped_key = crate::audit_key(0, &7777u64, 1, 0);
        assert!(
            FlPow::audit_policy_snapshot(dropped_key).is_none(),
            "a dropped audit must not leave an orphan policy snapshot"
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditDropped { worker: 7777, .. })
        )));

        // Dedupe: re-scheduling an already-pending audit is a no-op that
        // reports success (it would otherwise resolve twice and double-count
        // the worker's pass/fail tallies).
        let before = FlPow::pending_audits(0).len();
        assert!(FlPow::schedule_audit(0, &1_000u64, 1, 0, 0, 1));
        assert_eq!(FlPow::pending_audits(0).len(), before);
        assert_eq!(
            FlPow::unresolved_audits_by_epoch_worker(1, 1_000),
            1,
            "deduplicated scheduling must not double-lock settlement"
        );
    });
}

#[test]
fn delayed_selection_counter_is_released_exactly_at_resolution() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(FlPow::queue_audit_selection(
            5,
            AuditSelectionData {
                worker: 77,
                task_id: 0,
                epoch: 9,
                shard_index: 0,
                vrf_pre_output: [3u8; 32],
                submitted_at: 1,
                num_leaves: 50,
            }
        ));
        assert_ok!(FlPow::queue_audit_selection(
            6,
            AuditSelectionData {
                worker: 78,
                task_id: 0,
                epoch: 10,
                shard_index: 1,
                vrf_pre_output: [4u8; 32],
                submitted_at: 1,
                num_leaves: 50,
            }
        ));
        assert_eq!(FlPow::pending_selections_by_epoch_worker(9, 77), 1);
        assert_eq!(FlPow::pending_selections_by_epoch_worker(10, 78), 1);
        assert_eq!(FlPow::pending_selections_by_task(0), 2);
        assert!(crate::PendingSelectionsByTask::<Test>::contains_key(0));
        assert!(FlPow::has_unresolved_audit_work(9, &77));
        assert!(FlPow::has_open_audit_work(&77));
        assert!(FlPow::has_open_audit_work(&78));
        assert!(FlPow::has_unresolved_task_work(0));
        assert!(!FlPow::has_unresolved_task_work(1));

        System::set_block_number(5);
        let _ = <FlPow as Hooks<u64>>::on_initialize(5);
        assert_eq!(FlPow::pending_selections_by_epoch_worker(9, 77), 0);
        assert_eq!(FlPow::pending_selections_by_epoch_worker(10, 78), 1);
        assert_eq!(FlPow::pending_selections_by_task(0), 1);
        assert!(crate::PendingSelectionsByTask::<Test>::contains_key(0));
        assert!(FlPow::queued_audit_selections(5).is_empty());
        assert!(FlPow::has_unresolved_task_work(0));

        System::set_block_number(6);
        let _ = <FlPow as Hooks<u64>>::on_initialize(6);
        assert_eq!(FlPow::pending_selections_by_epoch_worker(10, 78), 0);
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert!(
            !crate::PendingSelectionsByTask::<Test>::contains_key(0),
            "the zero counter must remove its storage key"
        );
        assert!(FlPow::queued_audit_selections(6).is_empty());
        assert!(!FlPow::has_unresolved_task_work(0));
    });
}

#[test]
fn excessive_steps_are_rejected() {
    // Slice 0 (docs/FLPOW_SECURITY.md): num_steps is self-reported and had NO
    // upper bound — MaxTrainSteps was referenced only by difficulty
    // adjustment. PoTT derives audited step indices modulo k, so an absurd k
    // dilutes the audited fraction m/k to nothing.
    let params = TestShards::demo(3, 2);
    let mut task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 1, &[9u8; 32]);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 2_200,
            std_norm_quantized: 25,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        max_train_steps: 500,
        ..VerificationContext::default()
    };

    let absurd = encode_commitment(&task, worker.clone(), 1, u32::MAX, vrf_data.clone());
    assert_eq!(
        verify_commitment(&absurd, &task, &context).unwrap_err(),
        VerificationError::ExcessiveSteps
    );

    // At the bound it still passes.
    let at_bound = encode_commitment(&task, worker.clone(), 1, 500, vrf_data.clone());
    assert!(verify_commitment(&at_bound, &task, &context).is_ok());
    task.min_train_steps = 501;
    let above_bound = encode_commitment(&task, worker, 1, 501, vrf_data);
    assert_eq!(
        verify_commitment(&above_bound, &task, &context).unwrap_err(),
        VerificationError::ExcessiveSteps
    );
}

#[test]
fn insufficient_steps_are_rejected() {
    let params = TestShards::demo(3, 2);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 1, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker, 1, 10, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 2_200,
            std_norm_quantized: 25,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };

    let error = verify_commitment(&commitment, &task, &context).unwrap_err();
    assert_eq!(error, VerificationError::InsufficientSteps);
}

#[test]
fn zero_or_huge_num_samples_is_rejected() {
    // MED-6: num_samples is self-reported and becomes the reward-side
    // contribution weight, so zero (work on no data) and absurd values must
    // both be rejected.
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 1, &[9u8; 32]);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 2_200,
            std_norm_quantized: 25,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        max_samples_per_round: 1_000_000,
        ..VerificationContext::default()
    };

    let mut zero = encode_commitment(&task, worker.clone(), 1, 60, vrf_data.clone());
    zero.num_samples = 0;
    assert_eq!(
        verify_commitment(&zero, &task, &context).unwrap_err(),
        VerificationError::InvalidNumSamples,
    );

    let mut huge = encode_commitment(&task, worker, 1, 60, vrf_data);
    huge.num_samples = 1_000_001;
    assert_eq!(
        verify_commitment(&huge, &task, &context).unwrap_err(),
        VerificationError::InvalidNumSamples,
    );
}

#[test]
fn dp_sigma_below_minimum_is_rejected() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    // encode_commitment sets dp_sigma_quantized = 800_000.
    let commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        min_dp_sigma_quantized: 900_000, // above the declared 800_000
        ..VerificationContext::default()
    };

    let error = verify_commitment(&commitment, &task, &context).unwrap_err();
    assert_eq!(error, VerificationError::DpSigmaTooLow);
}

#[test]
fn dp_sigma_at_minimum_is_accepted() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        min_dp_sigma_quantized: 800_000, // exactly the declared sigma
        ..VerificationContext::default()
    };

    assert!(verify_commitment(&commitment, &task, &context).is_ok());
}

#[test]
fn dp_sigma_above_maximum_is_rejected() {
    // HIGH-3: sigma is the DP *billing* input, so an absurdly high self-report
    // (e.g. 80.0 = 80_000_000 quantized) would collapse the per-round epsilon
    // estimate to ~0 while the worker trains at a low sigma. The upper bound
    // closes that loophole.
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let mut commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    commitment.dp_sigma_quantized = 80_000_000; // sigma 80.0
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        max_dp_sigma_quantized: 5_000_000, // sigma 5.0
        ..VerificationContext::default()
    };

    assert_eq!(
        verify_commitment(&commitment, &task, &context).unwrap_err(),
        VerificationError::DpSigmaTooHigh,
    );

    // At the bound it still passes.
    commitment.dp_sigma_quantized = 5_000_000;
    assert!(verify_commitment(&commitment, &task, &context).is_ok());
}

#[test]
fn direct_verification_ignores_legacy_worker_norm_records() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker, 0, 60, vrf_data);

    // The old sentinel is retained only for storage/API compatibility. Direct
    // verification cannot turn it into an immediate audit in runtime spec 39.
    let sentinel_record = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 0,
            std_norm_quantized: crate::NO_BASELINE_STD_SENTINEL,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };
    let outcome = verify_commitment(&commitment, &task, &sentinel_record).unwrap();
    assert!(!outcome.should_audit, "legacy sentinel must be inert");

    // Populated historical values are equally inert.
    let ordinary_record = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };
    let outcome = verify_commitment(&commitment, &task, &ordinary_record).unwrap();
    assert!(
        !outcome.should_audit,
        "ordinary legacy norm telemetry must not trigger an immediate audit"
    );
}

#[test]
fn worker_selected_norm_telemetry_does_not_drive_security_decisions() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    // This value is deliberately far outside the worker record's historical
    // range, but it carries a valid range/mod proof for the chosen scalar.
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 1,
            std_norm_quantized: 1,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        max_norm_deviation_multiplier: 1,
        task_id: task.id,
        ..VerificationContext::default()
    };

    let outcome = verify_commitment(&commitment, &task, &context)
        .expect("valid bounded telemetry must not be rejected as training evidence");
    assert!(
        !outcome.should_audit,
        "norm telemetry must not select an audit"
    );
}

fn setup_valid_submission() -> (
    flchain_task_registry::TrainingTaskOf<Test>,
    crate::GradientCommitmentOf<Test>,
) {
    let vrf_pair = test_vrf_keypair();

    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(1),
        80,
        5_000,
        9_900,
        4,
    ));
    declare_worker_fingerprint(1);
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(1),
        CreateTaskParams {
            task_profile: Default::default(),
            epoch: 1,
            model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
            parameter_count: 7_000_000_000,
            num_shards: 4,
            model_hash: [3u8; 32],
            min_train_steps: 50,
            crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
            expected_round_cost: 0,
            privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
        },
        10_000,
    ));
    assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
    assert_ok!(FlPow::update_worker_record(
        RuntimeOrigin::root(),
        1u64,
        12_300,
        100,
    ));
    assert_ok!(FlPow::register_vrf_key(
        RuntimeOrigin::signed(1),
        vrf_pair.public().0,
    ));

    let task = TaskRegistry::tasks(0).expect("task stored");

    let submission_context_hash = current_submission_context_hash();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &submission_context_hash);

    let commitment = GradientCommitmentData {
        worker: 1u64,
        task_id: task.id,
        shard_index: 0,
        epoch: task.epoch,
        num_samples: 128,
        num_steps: 60,
        dp_sigma_quantized: 800_000,
        dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
        vrf_output: vrf_data,
        submitted_at: 99,
        model_hash: task.model_hash,
        verification_profile: task.verification_profile,
        update_root: [0u8; 32],
        masked_payload_hash: [0u8; 32],
        params_id: [0u8; 32],
        vector_meta: None,
        dp_policy: None,
        transcript_meta: None,
    };

    (task, commitment)
}

/// Host-side wall-clock sample of one `submit_commitment` dispatch (VRF
/// verification, claim checks, in-memory mock storage). Ignored by default:
///
/// ```text
/// cargo test -p flchain-fl-pow --release measure_submit_commitment_cost \
///     -- --ignored --nocapture
/// ```
///
/// This is a NATIVE measurement with the mock runtime configuration.
/// It is not a wasm number and not representative of
/// validator hardware, so it must never be copied into `weights.rs`.
#[test]
#[ignore = "timing sample, run on demand"]
fn measure_submit_commitment_cost() {
    const ITERATIONS: usize = 200;
    let mut micros = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        new_test_ext().execute_with(|| {
            let (_, commitment) = setup_valid_submission();
            let started = std::time::Instant::now();
            assert_ok!(FlPow::submit_commitment(
                RuntimeOrigin::signed(1),
                commitment.clone(),
            ));
            micros.push(started.elapsed().as_secs_f64() * 1e6);
        });
    }
    micros.sort_by(|a, b| a.partial_cmp(b).expect("finite timings"));
    println!(
        "submit_commitment native sample over {ITERATIONS} runs: \
             min {:.1} us, median {:.1} us, p95 {:.1} us, max {:.1} us",
        micros[0],
        micros[ITERATIONS / 2],
        micros[ITERATIONS * 95 / 100],
        micros[ITERATIONS - 1],
    );
}

#[test]
fn pallet_verifies_and_stores_commitments() {
    new_test_ext().execute_with(|| {
        let (task, commitment) = setup_valid_submission();
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment.clone(),
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
        assert_eq!(FlPow::verified_commitments(0)[0].submitted_at, 0);
        assert!(
            FlPow::cohort_norms((task.id, task.epoch, 0)).is_empty(),
            "spec 39 must not index worker-selected norm telemetry"
        );
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::CohortAnomaliesFlagged { .. })
        )));

        // Spec 23: task assignments outlive registration, so a worker that
        // deregistered (and whose bond the unbonding path releases) must not
        // keep submitting on the stale assignment with nothing left to
        // slash. The gate fires BEFORE the duplicate check would.
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        let mut resubmission = commitment.clone();
        resubmission.epoch = task.epoch + 1;
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), resubmission.clone()),
            crate::Error::<Test>::WorkerNotRegistered,
        );
        // Re-registering restores eligibility (the stale-assignment path is
        // gated on live registration, not on a fresh assignment).
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), resubmission),
            crate::Error::<Test>::EpochMismatch,
        );

        // Permissionless pruning is gated on the retention window: the task
        // is at epoch 1 and the window is 2 epochs, so a signed prune of
        // epochs < 2 is premature. Root may still prune in emergencies.
        assert_noop!(
            FlPow::prune_verified_commitments(RuntimeOrigin::signed(1), 0, 2),
            crate::Error::<Test>::RetentionNotElapsed,
        );
        // Pruning epochs strictly before the commitment's epoch (1) keeps it.
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            1
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
        let audit = crate::audit_key(0, &1u64, 1, 0);

        // A still-pending audit pins the original DP/transcript evidence even
        // before its vote window has been drawn.
        PendingAudits::<Test>::mutate(0, |pending| {
            pending
                .try_push(AuditRequestData {
                    worker: 1,
                    task_id: 0,
                    epoch: 1,
                    shard_index: 0,
                    audit_score_parts: 0,
                    requested_at: 0,
                })
                .expect("pending audit fits");
        });
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            2
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
        PendingAudits::<Test>::remove(0);

        // The live base vote also retains evidence independently of the
        // pending queue observation.
        crate::AuditVoteDeadlines::<Test>::insert(audit, System::block_number() + 20);
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            2
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
        crate::AuditVoteDeadlines::<Test>::remove(audit);

        // A provisional verdict pins the same evidence throughout its
        // challenge lifecycle.
        crate::SettledAuditVotes::<Test>::insert(
            audit,
            (true, BoundedVec::default(), System::block_number() + 50),
        );
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            2
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);

        // Once the verdict lifecycle is pruned, the next retention pass frees
        // the old commitment slot.
        crate::SettledAuditVotes::<Test>::remove(audit);
        crate::InconclusiveAuditKeys::<Test>::insert(audit, ());
        // Model the delayed selection having drained before final cleanup.
        crate::PendingSelectionsByEpochWorker::<Test>::remove(1, 1);
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            2
        ));
        assert!(!crate::InconclusiveAuditKeys::<Test>::contains_key(audit));
        assert_eq!(FlPow::verified_commitments(0).len(), 0);
    });
}

#[test]
fn parent_hash_only_vrf_submission_is_rejected() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        System::set_block_number(7);
        let task = TaskRegistry::tasks(0).expect("task stored");
        let parent_hash = frame_system::Pallet::<Test>::parent_hash();
        let mut raw_parent_hash = [0u8; 32];
        raw_parent_hash.copy_from_slice(parent_hash.as_ref());
        let old_vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &raw_parent_hash);
        let commitment = encode_bounded_commitment(&task, 1u64, 0, 60, old_vrf_data, 99);

        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::VrfProofInvalid
        );
    });
}

#[test]
fn pallet_requires_v2_payload_metadata_for_sketch_tasks() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        let sketch_config = v2_sketch_config();

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(sketch_config),
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        let submission_context_hash = current_submission_context_hash();
        let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &submission_context_hash);
        let mut commitment = encode_bounded_commitment(&task, 1u64, 0, 60, vrf_data, 99);

        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment.clone()),
            crate::Error::<Test>::SketchMetadataInvalid
        );

        commitment.update_root = [8u8; 32];
        commitment.masked_payload_hash = [9u8; 32];
        crate::RequirePayloadRoot::<Test>::put(true);
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment.clone()),
            crate::Error::<Test>::VectorMetaInvalid
        );
        commitment.vector_meta = Some(VectorCommitmentMetaData {
            payload_root: Some([10u8; 32]),
            ..v21_meta()
        });
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment.clone(),
        ));
        let bindings = FlPow::v2_commitment_bindings(0, 1);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].0, 1);
        assert_eq!(bindings[0].1, 0);
        assert_eq!(bindings[0].2, [8u8; 32]);
        assert_eq!(bindings[0].3, Some(128));
        assert_eq!(bindings[0].4, Some([10u8; 32]));
        assert_eq!(bindings[0].5, [9u8; 32]);
        assert_eq!(FlPow::v2_commitment_shards(0, 1), vec![0]);
        assert!(crate::VerifiedV2CommitmentShards::<Test>::contains_key(
            0, 1
        ));

        // Another commitment for the same worker/task/epoch/shard is
        // rejected and cannot duplicate the presence entry.
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::DuplicateCommitment,
        );
        assert_eq!(FlPow::v2_commitment_shards(0, 1), vec![0]);

        // Pruning rebuilds the index and stores an explicit empty key when
        // the last V2 commitment disappears; future guard reads therefore do
        // not fall back to decoding the proof-bearing vector.
        crate::PendingAudits::<Test>::remove(0);
        crate::PendingSelectionsByEpochWorker::<Test>::remove(1, 1);
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::root(),
            0,
            2
        ));
        assert!(FlPow::verified_commitments(0).is_empty());
        assert!(crate::VerifiedV2CommitmentShards::<Test>::contains_key(
            0, 1
        ));
        assert!(FlPow::v2_commitment_shards(0, 1).is_empty());
    });
}

#[test]
fn vrf_proof_round_trips_correctly() {
    new_test_ext().execute_with(|| {
        let pair = test_vrf_keypair();
        let input = construct_vrf_input(0, 4, 0, &[0u8; 32]);
        let sign_data = input.clone().into_sign_data();
        let signature = pair.vrf_sign(&sign_data);
        let public = sp_core::sr25519::Public::from_raw(pair.public().0);
        assert!(
            public.vrf_verify(&sign_data, &signature),
            "raw vrf verify failed"
        );

        let expected_output = pair.make_bytes::<32>(b"FLCHAIN-AUDIT-SCORE-V1", &input);
        let vrf_data = make_vrf_output(&pair, 0, 4, 0, &[0u8; 32]);
        assert!(
            crate::vrf::verify_vrf_proof(&vrf_data, &pair.public().0, 0, 4, 0, &[0u8; 32]),
            "verify_vrf_proof failed"
        );
        assert_eq!(
            derive_vrf_output(&vrf_data, &pair.public().0, 0, 4, 0, &[0u8; 32]),
            Some(expected_output),
        );
    });
}

#[test]
fn difficulty_adjustment_is_clamped() {
    assert_eq!(adjust_difficulty(100, 10_000, 30_000, 50, 500), 125);
    assert_eq!(adjust_difficulty(100, 100_000, 30_000, 50, 500), 75);
}

#[test]
fn epoch_transition_updates_current_difficulty() {
    new_test_ext().execute_with(|| {
        assert_eq!(FlPow::current_difficulty_k(), 50);

        let vrf_pair = test_vrf_keypair();

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        System::set_block_number(1);
        let submission_context_hash = current_submission_context_hash();
        let vrf_data = make_vrf_output(&vrf_pair, task.id, 1, 0, &submission_context_hash);

        let mut commitment = GradientCommitmentData {
            worker: 1u64,
            task_id: task.id,
            shard_index: 0,
            epoch: 1,
            num_samples: 128,
            num_steps: 60,
            dp_sigma_quantized: 800_000,
            dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
            vrf_output: vrf_data,
            submitted_at: 0,
            model_hash: task.model_hash,
            verification_profile: task.verification_profile,
            update_root: [0u8; 32],
            masked_payload_hash: [0u8; 32],
            params_id: [0u8; 32],
            vector_meta: None,
            dp_policy: None,
            transcript_meta: None,
        };
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment.clone(),
        ));

        System::set_block_number(4);
        commitment.submitted_at = u64::MAX;
        commitment.shard_index = 1;
        // Must re-prove for the new shard.
        let submission_context_hash1 = current_submission_context_hash();
        let vrf_data1 = make_vrf_output(&vrf_pair, task.id, 1, 1, &submission_context_hash1);
        commitment.vrf_output = vrf_data1;
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment,
        ));
        assert_eq!(EpochSubmissionRange::<Test>::get(0, 1), Some((1, 4)));

        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(0));
        <FlPow as flchain_task_registry::TaskEpochObserver>::on_task_epoch_advanced(0, 1);
        // With blocks 1..4, span = 4, round time = 4 * 3000 = 12000, which the
        // anti-manipulation clamp lifts to the target/2 floor (15000).
        // new_k = 50 * 30000 / 15000 = 100, clamped to 62 via +25%.
        assert_eq!(FlPow::current_difficulty_k(), 62);
    });
}

#[test]
fn duplicate_submission_is_rejected() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        System::set_block_number(1);
        let submission_context_hash = current_submission_context_hash();
        let vrf_data = make_vrf_output(&vrf_pair, task.id, 1, 0, &submission_context_hash);

        let commitment = GradientCommitmentData {
            worker: 1u64,
            task_id: task.id,
            shard_index: 0,
            epoch: 1,
            num_samples: 128,
            num_steps: 60,
            dp_sigma_quantized: 800_000,
            dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
            vrf_output: vrf_data,
            submitted_at: 1,
            model_hash: task.model_hash,
            verification_profile: task.verification_profile,
            update_root: [0u8; 32],
            masked_payload_hash: [0u8; 32],
            params_id: [0u8; 32],
            vector_meta: None,
            dp_policy: None,
            transcript_meta: None,
        };

        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment.clone(),
        ));

        // Second submission with same (worker, task, epoch, shard) must fail
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::DuplicateCommitment
        );
    });
}

#[test]
fn legacy_plaintext_vote_is_retired_and_cannot_release_a_pending_audit() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert!(FlPow::schedule_audit(7, &1u64, 3, 2, 123, 42));
        let key = crate::audit_key(7, &1u64, 3, 2);

        // Call 4 is ABI-stable but unconditionally retired. In particular, a
        // missing committee can no longer activate the legacy fallback path.
        assert!(FlPow::audit_committee_members(key).is_none());
        assert_noop!(
            FlPow::vote_audit(RuntimeOrigin::signed(90), 7, 1u64, 3, 2, false, 8_750),
            crate::Error::<Test>::LegacyAuditVoteRetired,
        );
        assert_eq!(FlPow::pending_audits(7).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(3, 1), 1);
        assert!(FlPow::audit_results(7).is_empty());
        assert!(FlPow::audit_votes((7, 1u64, 3, 2)).is_empty());

        // Sampling a committee does not re-enable plaintext voting either;
        // calls 8--10 are the sole base-vote lifecycle.
        crate::AuditBeacons::<Test>::insert(key, ([0x17; 32], 50));
        assert!(FlPow::draw_audit_committee(7, &1u64, 3, 2));
        assert_noop!(
            FlPow::vote_audit(RuntimeOrigin::signed(90), 7, 1u64, 3, 2, true, 9_000),
            crate::Error::<Test>::LegacyAuditVoteRetired,
        );
        assert_eq!(FlPow::pending_audits(7).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(3, 1), 1);
        assert!(FlPow::audit_results(7).is_empty());
    });
}

#[test]
fn advance_task_epoch_requires_current_epoch_commitment_then_advances() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        let submit_for_epoch = |epoch: u32| {
            let task = TaskRegistry::tasks(0).expect("task stored");
            assert_eq!(task.epoch, epoch, "on-chain task epoch");
            let submission_context_hash = current_submission_context_hash();
            let vrf_data = make_vrf_output(&vrf_pair, task.id, epoch, 0, &submission_context_hash);
            let commitment = GradientCommitmentData {
                worker: 1u64,
                task_id: task.id,
                shard_index: 0,
                epoch,
                num_samples: 128,
                num_steps: 60,
                dp_sigma_quantized: 800_000,
                dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
                vrf_output: vrf_data,
                submitted_at: 99,
                model_hash: task.model_hash,
                verification_profile: task.verification_profile,
                update_root: [0u8; 32],
                masked_payload_hash: [0u8; 32],
                params_id: [0u8; 32],
                vector_meta: None,
                dp_policy: None,
                transcript_meta: None,
            };
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment)
        };

        // No verified commitment in epoch 1 yet: the round is not complete.
        assert_noop!(
            FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochNotComplete,
        );

        assert_ok!(submit_for_epoch(1));

        // Permissionless: any signed account can crank once the gate is met.
        assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(42), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);

        // Immediately advancing again is blocked: epoch 2 has no commitments.
        assert_noop!(
            FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochNotComplete,
        );

        // The same worker+shard can submit again in the NEW epoch (the
        // duplicate key includes the epoch), and the round can advance again.
        assert_ok!(submit_for_epoch(2));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
        assert_eq!(FlPow::commitments_at(0, 1).len(), 1);
        assert_eq!(FlPow::commitments_at(0, 2).len(), 1);
        assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 3);

        // Unknown task fails cleanly.
        assert_noop!(
            FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 99),
            crate::Error::<Test>::TaskNotFound,
        );

        // The task is now at epoch 3, so epochs < 1 have passed the 2-epoch
        // retention window and any signed account may prune them.
        assert_ok!(FlPow::prune_verified_commitments(
            RuntimeOrigin::signed(42),
            0,
            1
        ));
        // Epoch-1 data is still inside the retention window.
        assert_noop!(
            FlPow::prune_verified_commitments(RuntimeOrigin::signed(42), 0, 2),
            crate::Error::<Test>::RetentionNotElapsed,
        );
    });
}

#[test]
fn prune_audit_results_reclaims_slots_for_settled_epochs() {
    new_test_ext().execute_with(|| {
        // AuditResults only ever appends in resolve_audit; without a drain
        // path the bounded buffer fills and audit resolution bricks the task
        // (observed live on the devnet at task epoch 74). Seed results across
        // epochs directly and exercise the root-only prune extrinsic.
        let result = |epoch: u32| crate::AuditResultData::<u64> {
            worker: 1u64,
            task_id: 0,
            epoch,
            shard_index: 0,
            passed: true,
            audit_score_bps: 10_000,
            resolved_at: 5,
        };
        crate::AuditResults::<Test>::mutate(0, |entries| {
            for epoch in [1u32, 1, 2, 3] {
                entries.try_push(result(epoch)).expect("capacity");
            }
        });
        assert_eq!(FlPow::audit_results(0).len(), 4);

        // Signed pruning requires an existing task (the retention gate reads
        // the task's current epoch); no task 0 exists in this test.
        assert_noop!(
            FlPow::prune_audit_results(RuntimeOrigin::signed(1), 0, 2),
            crate::Error::<Test>::TaskNotFound,
        );

        // Pruning before epoch 1 is a no-op.
        assert_ok!(FlPow::prune_audit_results(RuntimeOrigin::root(), 0, 1));
        assert_eq!(FlPow::audit_results(0).len(), 4);

        // Pruning before epoch 2 removes both epoch-1 results.
        assert_ok!(FlPow::prune_audit_results(RuntimeOrigin::root(), 0, 2));
        let remaining: Vec<u32> = FlPow::audit_results(0)
            .iter()
            .map(|entry| entry.epoch)
            .collect();
        assert_eq!(remaining, vec![2, 3]);

        // Pruning everything empties the buffer so resolve_audit can append.
        assert_ok!(FlPow::prune_audit_results(RuntimeOrigin::root(), 0, 4));
        assert_eq!(FlPow::audit_results(0).len(), 0);

        // Untouched tasks are unaffected.
        assert_ok!(FlPow::prune_audit_results(RuntimeOrigin::root(), 7, 100));
        assert_eq!(FlPow::audit_results(7).len(), 0);
    });
}

// ---------------------------------------------------------------------------
// M3 (spec 12): V2.1 vector-commitment metadata validation
// ---------------------------------------------------------------------------

fn v21_meta() -> VectorCommitmentMetaData {
    VectorCommitmentMetaData {
        // Must be >= the fixture's sketch_dim (128) — the cross-module HIGH-1
        // binding rejects vectors shorter than the task's sketch.
        vector_len: 128,
        chunk_count: 32,
        quantization_version: crate::V21_QUANTIZATION_VERSION,
        payload_root: None,
    }
}

#[test]
fn v21_vector_meta_historical_scale_layout_is_unchanged() {
    // FL-005 deliberately keeps `payload_root: Option<[u8; 32]>` in place.
    // These exact pre-v4 bytes pin both the field order and Option encoding so
    // the new genesis policy cannot accidentally become a stored-type change.
    let without_root = v21_meta().encode();
    assert_eq!(
        without_root,
        vec![
            0x80, 0x00, 0x00, 0x00, // vector_len = 128 (u32 LE)
            0x20, 0x00, 0x00, 0x00, // chunk_count = 32 (u32 LE)
            0x01, 0x00, // quantization_version = 1 (u16 LE)
            0x00, // payload_root = None
        ]
    );

    let with_root = VectorCommitmentMetaData {
        payload_root: Some([0xA5; 32]),
        ..v21_meta()
    }
    .encode();
    assert_eq!(&with_root[..11], &[0x80, 0, 0, 0, 0x20, 0, 0, 0, 1, 0, 1]);
    assert_eq!(&with_root[11..], &[0xA5; 32]);
}

/// A V2 task + fully valid commitment pair for pure `verify_commitment`
/// tests of the V2.1 metadata surface.
fn v2_verify_fixture() -> (
    TestShards,
    TrainingTask,
    GradientCommitment,
    VerificationContext,
) {
    let params = TestShards::demo(4, 3);
    let mut task = task(&params);
    task.verification_profile = VerificationProfile::V2Sketch;
    task.sketch_config = Some(v2_sketch_config());
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let mut commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    commitment.update_root = [8u8; 32];
    commitment.masked_payload_hash = [9u8; 32];
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };
    (params, task, commitment, context)
}

#[test]
fn v21_vector_meta_accepted_when_valid() {
    let (_params, task, mut commitment, context) = v2_verify_fixture();
    // Legacy V2.0 (no metadata) stays valid.
    assert!(verify_commitment(&commitment, &task, &context).is_ok());
    // Valid V2.1 metadata is accepted, with or without a payload root.
    commitment.vector_meta = Some(v21_meta());
    assert!(verify_commitment(&commitment, &task, &context).is_ok());
    commitment.vector_meta = Some(VectorCommitmentMetaData {
        payload_root: Some([5u8; 32]),
        ..v21_meta()
    });
    assert!(verify_commitment(&commitment, &task, &context).is_ok());
}

#[test]
fn production_payload_root_policy_rejects_legacy_absence() {
    let (_params, task, mut commitment, context) = v2_verify_fixture();

    let strict = VerificationContext {
        require_payload_root: true,
        ..context.clone()
    };
    // Legacy V2.0 has no vector metadata at all.
    assert_eq!(
        verify_commitment(&commitment, &task, &strict).unwrap_err(),
        VerificationError::VectorMetaInvalid,
    );

    // V2.1 without the new root remains decodable but is not admissible under
    // the production policy.
    commitment.vector_meta = Some(v21_meta());
    assert!(verify_commitment(&commitment, &task, &context).is_ok());
    assert_eq!(
        verify_commitment(&commitment, &task, &strict).unwrap_err(),
        VerificationError::VectorMetaInvalid,
    );

    commitment.vector_meta = Some(VectorCommitmentMetaData {
        payload_root: Some([7u8; 32]),
        ..v21_meta()
    });
    assert!(verify_commitment(&commitment, &task, &strict).is_ok());
}

#[test]
fn v21_vector_meta_rejects_malformed_fields() {
    let (_params, task, commitment, context) = v2_verify_fixture();
    let cases = [
        VectorCommitmentMetaData {
            vector_len: 0,
            ..v21_meta()
        },
        VectorCommitmentMetaData {
            chunk_count: 0,
            ..v21_meta()
        },
        VectorCommitmentMetaData {
            chunk_count: 129, // > vector_len (128)
            ..v21_meta()
        },
        // Shorter than the task's sketch_dim (128) — the cross-module HIGH-1
        // binding must reject it.
        VectorCommitmentMetaData {
            vector_len: 64,
            chunk_count: 16,
            ..v21_meta()
        },
        VectorCommitmentMetaData {
            quantization_version: crate::V21_QUANTIZATION_VERSION + 1,
            ..v21_meta()
        },
        VectorCommitmentMetaData {
            payload_root: Some([0u8; 32]),
            ..v21_meta()
        },
    ];
    for meta in cases {
        let mut tampered = commitment.clone();
        tampered.vector_meta = Some(meta);
        assert_eq!(
            verify_commitment(&tampered, &task, &context).unwrap_err(),
            VerificationError::VectorMetaInvalid,
        );
    }
}

#[test]
fn v21_vector_meta_rejected_on_v1_commitments() {
    let params = TestShards::demo(4, 3);
    let task = task(&params); // V1Norm
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let mut commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    commitment.vector_meta = Some(v21_meta());
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };
    assert_eq!(
        verify_commitment(&commitment, &task, &context).unwrap_err(),
        VerificationError::VectorMetaInvalid,
    );
}

#[test]
fn v2_commitment_bindings_expose_v21_metadata() {
    // Pure storage-shape test via the runtime-facing helper: verified
    // commitments surface (worker, shard, update_root, vector_len).
    new_test_ext().execute_with(|| {
        assert!(crate::pallet::Pallet::<Test>::v2_commitment_bindings(0, 1).is_empty());
    });
}

// === M7: committed DP policy ===

#[test]
fn dp_policy_bound_commitment_accepted_and_degenerate_rejected() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let mut commitment = encode_commitment(&task, worker, 0, 60, vrf_data);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };

    // Legacy path: no policy, still accepted.
    assert!(verify_commitment(&commitment, &task, &context).is_ok());

    // Policy-bound path: valid policy accepted.
    let valid = crate::DpPolicyData {
        sample_rate_milli: 1_000,
        clip_norm_quantized: 1_000_000,
        accountant_id: crate::DP_ACCOUNTANT_ID_RDP,
    };
    commitment.dp_policy = Some(valid);
    assert!(verify_commitment(&commitment, &task, &context).is_ok());

    // Degenerate policies rejected.
    let degenerate = [
        crate::DpPolicyData {
            sample_rate_milli: 0,
            ..valid
        },
        crate::DpPolicyData {
            sample_rate_milli: 1_001,
            ..valid
        },
        crate::DpPolicyData {
            clip_norm_quantized: 0,
            ..valid
        },
        crate::DpPolicyData {
            accountant_id: 0,
            ..valid
        },
        crate::DpPolicyData {
            accountant_id: 2,
            ..valid
        },
    ];
    for policy in degenerate {
        let mut tampered = commitment.clone();
        tampered.dp_policy = Some(policy);
        assert_eq!(
            verify_commitment(&tampered, &task, &context).unwrap_err(),
            VerificationError::DpPolicyInvalid,
        );
    }
}

// === ADR 0055: commitments carry no VSS proofs (spec 44) ===

#[test]
fn spec44_shard_index_is_bounded_by_task_shards() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-1".to_vec();
    let vrf_pair = test_vrf_keypair();
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    };
    let last = make_vrf_output(&vrf_pair, task.id, task.epoch, 3, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker.clone(), 3, 60, last);
    assert!(verify_commitment(&commitment, &task, &context).is_ok());

    let beyond = make_vrf_output(&vrf_pair, task.id, task.epoch, 4, &[9u8; 32]);
    let commitment = encode_commitment(&task, worker, 4, 60, beyond);
    assert_eq!(
        verify_commitment(&commitment, &task, &context).unwrap_err(),
        VerificationError::UnknownShard,
    );
}

#[test]
fn spec44_commitment_encoding_has_no_proof_payload() {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let vrf_pair = test_vrf_keypair();
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &[9u8; 32]);
    let commitment = encode_commitment(&task, b"worker-1".to_vec(), 0, 60, vrf_data);
    // The spec-43 layout carried ~2-4 KB of integer commitment and proofs.
    // Without them the fixed-size fields fit well under half a kilobyte.
    assert!(commitment.encode().len() < 512);
}

#[test]
fn spec40_submit_commitment_weight_fits_many_times_per_block() {
    use crate::weights::WeightInfo;
    // The normal-class budget is 75% of the 1 s default block ref_time.
    let normal_budget = 750_000_000_000u64;
    let per_submit = <() as WeightInfo>::submit_commitment().ref_time();
    // Spec 55 (ADR 0092): the charge is the measured cost (one VRF check
    // at ~0.35 ms plus ~0.35 ms of storage-side work with the reward
    // observer on its live path) times a 3x margin, not the old flat 20 ms.
    let measured = 350_000_000 + 350_000_000;
    assert!(
        per_submit >= crate::weights::COMPUTE_MARGIN * measured,
        "must still over-charge the measured work by the safety margin"
    );
    assert!(
        per_submit.saturating_mul(64) <= normal_budget,
        "a block must fit more than the old cap of 64 submissions"
    );
}

// === M7: on-chain DP budget ===

/// Full extrinsic-path setup shared by the DP budget tests: registered
/// worker 1, assigned V1 task 0 (4 shards), calibrated
/// worker record and registered VRF key.
fn setup_worker1_v1_task(vrf_pair: &sr25519::Pair) {
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(1),
        80,
        5_000,
        9_900,
        4,
    ));
    declare_worker_fingerprint(1);
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(1),
        CreateTaskParams {
            task_profile: Default::default(),
            epoch: 1,
            model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
            parameter_count: 7_000_000_000,
            num_shards: 4,
            model_hash: [3u8; 32],
            min_train_steps: 50,
            crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
            expected_round_cost: 0,
            privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
        },
        10_000,
    ));
    assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
    assert_ok!(FlPow::update_worker_record(
        RuntimeOrigin::root(),
        1u64,
        12_300,
        100,
    ));
    assert_ok!(FlPow::register_vrf_key(
        RuntimeOrigin::signed(1),
        vrf_pair.public().0,
    ));
}

/// Build a shard-0 commitment for the task's CURRENT epoch, signed against
/// the current submission context.
fn worker1_shard0_commitment(vrf_pair: &sr25519::Pair) -> GradientCommitmentData<u64> {
    let task = TaskRegistry::tasks(0).expect("task stored");
    let submission_context_hash = current_submission_context_hash();
    let vrf_data = make_vrf_output(vrf_pair, task.id, task.epoch, 0, &submission_context_hash);
    let mut commitment = encode_bounded_commitment(&task, 1u64, 0, 60, vrf_data, 99);
    commitment.dp_policy = Some(crate::DpPolicyData {
        sample_rate_milli: 1_000,
        clip_norm_quantized: 1_000_000,
        accountant_id: crate::DP_ACCOUNTANT_ID_RDP,
    });
    commitment
}

#[test]
fn legacy_singleton_assignment_is_rejected_after_cohort_upgrade() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        assert_eq!(TaskRegistry::task_assignments(0).len(), 4);

        // Simulate an in-place spec-37 -> spec-38 upgrade: the task remains
        // Assigned with one worker per shard, while the runtime's mandatory
        // cohort rises to three. Commitment admission must fail before any
        // verification, audit or accounting side effect.
        TEST_MIN_WORKERS_PER_SHARD.with(|value| value.set(3));
        let commitment = worker1_shard0_commitment(&vrf_pair);
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::InsufficientShardCohort,
        );
        assert!(!crate::SubmittedCommitments::<Test>::get((
            1u64, 0u64, 1u32, 0u16
        )));
        assert!(FlPow::verified_commitments(0).is_empty());
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), 0);
    });
}

#[test]
fn completion_request_rejects_new_commitment_without_side_effects() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        let commitment = worker1_shard0_commitment(&vrf_pair);

        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(1),
            0
        ));
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::TaskCompletionPending,
        );

        assert!(!crate::SubmittedCommitments::<Test>::get((
            1u64, 0u64, 1u32, 0u16
        )));
        assert!(FlPow::verified_commitments(0).is_empty());
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert!(!FlPow::has_unresolved_task_work(0));
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), 0);
    });
}

#[test]
fn production_samples_are_bounded_by_the_epoch_dataset_commitment() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        crate::RequireTranscript::<Test>::put(true);

        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment.clone()),
            crate::Error::<Test>::DatasetCommitmentMissing,
        );

        flchain_task_registry::WorkerDatasetCommitments::<Test>::insert(
            0,
            1u64,
            flchain_task_registry::DatasetCommitmentData {
                data_root: [9u8; 32],
                n_records: 50,
                effective_from_epoch: 1,
                committed_at: 1,
                previous: None,
            },
        );
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment.clone()),
            crate::Error::<Test>::NumSamplesExceedsDatasetCommitment,
        );

        commitment.num_samples = 50;
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment
        ));
    });
}

#[test]
fn production_samples_are_bounded_by_the_committed_step_budget() {
    // The n_records cap alone left a Medium inflation channel: with a large
    // dataset commitment a worker could declare num_samples = n_records
    // while training tiny batches, and the audit replays selected steps
    // rather than recounting samples. Once the PoTT binding is present the
    // declared count is additionally capped by num_leaves *
    // MaxBatchSizePerStep — the same per-step batch ceiling the audit's
    // reveal budget already implies.
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        crate::RequireTranscript::<Test>::put(true);

        // A large committed dataset: the n_records bound does NOT fire, so
        // the step budget is the only thing standing between the claim and
        // the contribution score.
        flchain_task_registry::WorkerDatasetCommitments::<Test>::insert(
            0,
            1u64,
            flchain_task_registry::DatasetCommitmentData {
                data_root: [9u8; 32],
                n_records: 1_000_000,
                effective_from_epoch: 1,
                committed_at: 1,
                previous: None,
            },
        );

        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        let budget = commitment.num_steps * 256;
        commitment.num_samples = budget + 1;
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment.clone()),
            crate::Error::<Test>::NumSamplesExceedsStepBudget,
        );
        // Rejected submissions record nothing.
        assert!(!crate::SubmittedCommitments::<Test>::get((
            1u64, 0u64, 1u32, 0u16
        )));
        assert!(FlPow::verified_commitments(0).is_empty());

        commitment.num_samples = budget;
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment
        ));
    });
}

#[test]
fn enabled_dp_budget_requires_policy_bound_attestation() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        crate::DpBudgetLimit::<Test>::put(u64::MAX);

        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.dp_policy = None;
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::DpPolicyInvalid,
        );
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), 0);
    });
}

#[test]
fn dp_budget_accrues_and_exhausts_per_worker_task() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);

        // Enable enforcement with room for exactly one round at the test
        // sigma/steps (sigma 0.8 quantized, 60 steps ~ 93.3 eps-milli).
        let per_round = crate::round_epsilon_milli(800_000, 60);
        assert!(per_round > 90_000 && per_round < 100_000);
        crate::DpBudgetLimit::<Test>::put(per_round + 10_000);

        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            worker1_shard0_commitment(&vrf_pair),
        ));
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), per_round);

        // Next epoch: the same (worker, task) pair would exceed the ceiling.
        assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0));
        assert_noop!(
            FlPow::submit_commitment(
                RuntimeOrigin::signed(1),
                worker1_shard0_commitment(&vrf_pair),
            ),
            crate::Error::<Test>::DpBudgetExhausted,
        );
        // Rejected submissions charge nothing.
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), per_round);
    });
}

#[test]
fn dp_budget_disabled_charges_nothing() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);

        // Mock default: MaxDpBudgetMilli = 0 (disabled).
        assert_eq!(crate::DpBudgetLimit::<Test>::get(), 0);
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            worker1_shard0_commitment(&vrf_pair),
        ));
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), 0);
    });
}

#[test]
fn zero_sigma_is_rejected_even_with_an_unbounded_budget() {
    // MED-5 boundary: with `DpBudgetLimit == u64::MAX`, `round_epsilon_milli`
    // for sigma 0 returns the u64::MAX infinite-spend sentinel, and
    // `spent.saturating_add(u64::MAX) == u64::MAX` would pass a `<= u64::MAX`
    // test exactly at the boundary. The noiseless submission must be rejected
    // regardless of the configured limit.
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        crate::DpBudgetLimit::<Test>::put(u64::MAX);

        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.dp_sigma_quantized = 0;
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::DpBudgetExhausted,
        );
        assert_eq!(FlPow::dp_budget_spent_milli(1u64, 0u64), 0);
    });
}

#[test]
fn update_worker_record_preserves_legacy_encoding_ranges() {
    // Preserve the pre-spec-39 worker-record encoding boundary. Values in the
    // reserved gap are neither populated legacy telemetry nor the exact
    // historical sentinel encoding and therefore remain invalid.
    new_test_ext().execute_with(|| {
        assert_noop!(
            FlPow::update_worker_record(RuntimeOrigin::root(), 1u64, 12_300, u128::MAX),
            crate::Error::<Test>::InvalidWorkerRecordStats,
        );
        assert_noop!(
            FlPow::update_worker_record(
                RuntimeOrigin::root(),
                1u64,
                12_300,
                crate::MAX_WORKER_STD_QUANTIZED,
            ),
            crate::Error::<Test>::InvalidWorkerRecordStats,
        );
        // Values between the populated-record cap and sentinel stay reserved.
        assert_noop!(
            FlPow::update_worker_record(
                RuntimeOrigin::root(),
                1u64,
                12_300,
                crate::MAX_WORKER_STD_QUANTIZED.saturating_add(1),
            ),
            crate::Error::<Test>::InvalidWorkerRecordStats,
        );
        // The exact historical sentinel stays writable for compatibility, but
        // spec 39 gives it no audit-selection semantics.
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            crate::NO_BASELINE_STD_SENTINEL,
        ));
        // An ordinary legacy std value is still accepted.
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
    });
}

#[test]
fn vrf_key_is_immutable_and_registration_block_is_stable() {
    new_test_ext().execute_with(|| {
        System::set_block_number(7);
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        let key = test_vrf_keypair().public().0;
        assert_ok!(FlPow::register_vrf_key(RuntimeOrigin::signed(1), key));
        assert_eq!(FlPow::vrf_key_registered_at(1u64), Some(7));
        // beacon = registered_at(7) + AuditEntropyDelayBlocks (this mock: 1).
        assert_eq!(FlPow::vrf_key_beacon_block(1u64), Some(8));

        // Retrying the same registration is idempotent and does not move the
        // future-beacon anchor.
        System::set_block_number(9);
        assert_ok!(FlPow::register_vrf_key(RuntimeOrigin::signed(1), key));
        assert_eq!(FlPow::vrf_key_registered_at(1u64), Some(7));
        // beacon = registered_at(7) + AuditEntropyDelayBlocks (this mock: 1).
        assert_eq!(FlPow::vrf_key_beacon_block(1u64), Some(8));

        assert_noop!(
            FlPow::register_vrf_key(RuntimeOrigin::signed(1), [0x55; 32]),
            crate::Error::<Test>::VrfKeyAlreadyRegistered,
        );
        assert_eq!(
            FlPow::worker_records(1u64).unwrap().vrf_public_key,
            Some(key)
        );
    });
}

#[test]
fn advance_task_epoch_rejects_v2_sketch_tasks() {
    // Spec 18: V2Sketch epochs advance only via Aggregation round
    // finalization. The legacy fl-pow crank stranded live rounds in `Open`
    // by running the task epoch ahead of the round state machine, so the
    // chain now rejects it regardless of client behaviour.
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(v2_sketch_config()),
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

        // Even with the profile gate FIRST, no commitment state matters:
        // the crank is rejected before the epoch-completeness check.
        assert_noop!(
            FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochAdvanceProfileMismatch,
        );
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 1);
    });
}

// === spec 46: permissionless empty-epoch skip ============================

/// Reproduction of the RequireTranscript first-epoch deadlock and its
/// designed rescue (spec 46). `commit_task_dataset` coverage starts at
/// `task.epoch + 1` by design — an audit-selected worker must not publish a
/// fabricated dataset retroactively covering the audited epoch — so a fresh
/// task's FIRST epoch can never satisfy the RequireTranscript
/// dataset-coverage gate: every submission is refused as unauditable, the
/// epoch can never produce a verified commitment, and `task.epoch` sat at
/// `params.epoch` forever before `skip_empty_task_epoch` existed.
#[test]
fn require_transcript_first_epoch_deadlock_and_skip_rescue() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        crate::RequireTranscript::<Test>::put(true);

        // The worker pre-commits its dataset; coverage starts at
        // `task.epoch + 1` = 2, never the current epoch 1.
        assert_ok!(TaskRegistry::commit_task_dataset(
            RuntimeOrigin::signed(1),
            0,
            [7u8; 32],
            500,
        ));
        assert_eq!(
            TaskRegistry::worker_dataset_commitment(0, 1u64)
                .expect("dataset commitment")
                .effective_from_epoch,
            2
        );

        // The deadlock shape: epoch 1 needs a verified commitment to
        // advance, but no commitment can ever be admitted against it.
        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::DatasetCommitmentMissing,
        );
        assert_noop!(
            FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochNotComplete,
        );

        // The rescue is gated on the epoch's grace window (mock: 10 blocks
        // from the block-1 assignment stamp), so a crank cannot churn
        // through epochs faster than workers can submit.
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochGraceNotElapsed,
        );
        System::set_block_number(11);
        assert_ok!(FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::EmptyTaskEpochSkipped {
                task_id: 0,
                skipped_epoch: 1,
                epoch: 2,
            })
        )));

        // Epoch 2 IS covered by the dataset commitment: the worker lands a
        // normal verified commitment — the task is unbricked.
        System::set_block_number(12);
        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        commitment.num_samples = 500;
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);

        // An epoch that produced work is not skippable again — the skip is
        // strictly for epochs that carried ZERO verified commitments.
        System::set_block_number(30);
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0),
            crate::Error::<Test>::EpochNotEmpty,
        );
        // And the normal advance path takes over once work exists.
        assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 3);
    });
}

/// The empty-epoch check covers V2 tasks through the same authoritative
/// commitment vector: a V2 task whose epoch carries no verified commitments
/// skips normally; once a V2 commitment lands, `v2_commitment_shards` (the
/// exact set `open_round` reads) is non-empty and the skip refuses.
#[test]
fn skip_empty_task_epoch_covers_v2_tasks() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let vrf_pair = test_vrf_keypair();
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V2Sketch,
                sketch_config: Some(v2_sketch_config()),
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));
        assert_ok!(FlPow::register_vrf_key(
            RuntimeOrigin::signed(1),
            vrf_pair.public().0,
        ));

        // Empty epoch + grace elapsed → permissionless skip.
        System::set_block_number(11);
        assert!(FlPow::v2_commitment_shards(0, 1).is_empty());
        assert_ok!(FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);

        // The V2 legacy-profile commitment below lands at epoch 2; the V2
        // shard index then reports shard 0 and the epoch is not skippable.
        System::set_block_number(12);
        let task = TaskRegistry::tasks(0).expect("task");
        let submission_context_hash = current_submission_context_hash();
        let vrf_data = make_vrf_output(&vrf_pair, task.id, 2, 0, &submission_context_hash);
        let mut commitment = encode_bounded_commitment(&task, 1u64, 0, 60, vrf_data, 12);
        commitment.update_root = [5u8; 32];
        commitment.masked_payload_hash = [6u8; 32];
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment
        ));
        assert_eq!(FlPow::v2_commitment_shards(0, 2), vec![0u16]);
        System::set_block_number(30);
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0),
            crate::Error::<Test>::EpochNotEmpty,
        );
    });
}

#[test]
fn skip_empty_task_epoch_gate_checks() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);

        // Unknown task fails cleanly.
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 99),
            crate::Error::<Test>::TaskNotFound,
        );

        // A second, never-assigned task cannot skip: only `Assigned`
        // (live-epoch) tasks have an epoch to rescue.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 1),
            crate::Error::<Test>::TaskNotAssigned,
        );

        // A missing epoch-start stamp is never proof of staleness — the
        // skip fails closed for tasks that predate the map.
        flchain_task_registry::TaskEpochStartedAt::<Test>::remove(0);
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochStartUnknown,
        );
        flchain_task_registry::TaskEpochStartedAt::<Test>::insert(0, 1u64);

        // Inside the grace window even a provably-empty epoch cannot be
        // skipped — workers may still be landing commitments.
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::EpochGraceNotElapsed,
        );

        // A task under a completion request must drain its frozen frontier
        // — skipping past `drain_epoch` would strand the drain.
        System::set_block_number(11);
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(1),
            0
        ));
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(1), 0),
            crate::Error::<Test>::TaskCompletionPending,
        );
    });
}

/// `advance_task_epoch_unchecked` re-stamps the epoch start, so the grace
/// window restarts on every advance — including the normal work-driven
/// paths (V1 crank and the aggregation epoch barrier).
#[test]
fn skip_empty_task_epoch_grace_restarts_on_advance() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);

        // Land one commitment so the NORMAL advance path applies, then
        // advance inside the original grace window.
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            worker1_shard0_commitment(&vrf_pair),
        ));
        assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(1), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);
        assert_eq!(
            flchain_task_registry::TaskEpochStartedAt::<Test>::get(0),
            Some(1u64)
        );

        // The fresh epoch 2 restarts the grace window at the advance
        // block: even though the epoch is empty, block 10 is still inside
        // the restarted 10-block window (1 + 10 = 11 is the first
        // skippable height).
        System::set_block_number(10);
        assert_noop!(
            FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0),
            crate::Error::<Test>::EpochGraceNotElapsed,
        );
        // Once the new window elapses the rescue applies again.
        System::set_block_number(11);
        assert_ok!(FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(42), 0));
        assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 3);
    });
}

// === P1b: sampled committees + commit-reveal voting ======================

/// The worker's `WORKER_RESERVE_ID` named reserve — the bond the spec-47
/// attributable audit-reveal miss slashes.
fn named_worker_reserve(who: u64) -> u128 {
    <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
        u64,
    >>::reserved_balance_named(&flchain_task_registry::WORKER_RESERVE_ID, &who)
}

fn bond_verifiers(count: u64) -> Vec<u64> {
    (0..count)
        .map(|i| {
            let who = 60 + i;
            assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
            declare_verifier_fingerprint(who);
            who
        })
        .collect()
}

/// ADR 0050: declare the genesis default policy's runtime fingerprint.
fn declare_worker_fingerprint(who: u64) {
    assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
        RuntimeOrigin::signed(who),
        BoundedVec::try_from(vec![[1u8; 32]]).expect("fingerprint bound"),
    ));
}

/// ADR 0050: declare the genesis default policy's runtime fingerprint.
fn declare_verifier_fingerprint(who: u64) {
    assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
        RuntimeOrigin::signed(who),
        BoundedVec::try_from(vec![[1u8; 32]]).expect("fingerprint bound"),
    ));
}

#[test]
fn base_committee_sampling_uses_the_pinned_beacon_not_retry_block_entropy() {
    fn draw_with_recent_hashes(recent_hash: [u8; 32]) -> Vec<u64> {
        new_test_ext().execute_with(|| {
            System::set_block_number(10);
            for height in [7u64, 8, 9] {
                frame_system::BlockHash::<Test>::insert(
                    height,
                    sp_runtime::testing::H256::from(recent_hash),
                );
            }
            bond_verifiers(10);
            const WORKER: u64 = 47;
            let key = crate::audit_key(0, &WORKER, 1, 0);
            assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
            crate::AuditBeacons::<Test>::insert(key, ([0xA5; 32], 50));
            assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
            FlPow::audit_committee_members(key)
                .expect("committee")
                .into_inner()
        })
    }

    // The permissionless retry caller controls when it submits call 18, so
    // recent block hashes must not affect membership after the audit beacon
    // has been pinned.
    let first = draw_with_recent_hashes([0x11; 32]);
    assert_eq!(first, draw_with_recent_hashes([0x22; 32]));
    assert_eq!(first, draw_with_recent_hashes([0x33; 32]));
}

#[test]
fn delegate_fallback_is_a_latch_not_a_switch() {
    // P1 blocker B5: a plain genesis boolean has no bootstrap — with the
    // fallback off, a fresh production chain has no bonded verifiers and
    // therefore a 0% effective audit rate. A latch gives the bootstrap
    // without leaving a permanent escape hatch back to validator-decided
    // audits.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        // Pool empty: the bootstrap fallback applies and the complete
        // delegate committee is snapshotted for stable voting and later
        // challenge disjointness.
        let key = crate::audit_key(0, &1u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x21; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &1u64, 1, 0));
        assert_eq!(
            FlPow::audit_committee_members(key)
                .expect("bootstrap snapshot")
                .into_inner(),
            vec![90, 91, 92]
        );
        assert!(!FlPow::delegate_fallback_closed());

        // Once the pool reaches the minimum, the latch closes permanently...
        bond_verifiers(3);
        let key2 = crate::audit_key(0, &2u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key2, ([0x22; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &2u64, 1, 0));
        assert!(FlPow::delegate_fallback_closed());
        let members = FlPow::audit_committee_members(key2).expect("committee");
        assert_eq!(members.len(), 3, "sampled from the verifier pool");
        assert!(
            !members.contains(&2u64),
            "the audited worker never sits on its own committee"
        );

        // ...and stays closed even if the pool shrinks below the minimum.
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(60)));
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(61)));
        assert!(FlPow::schedule_audit(0, &3u64, 1, 0, 0, 1));
        let key3 = crate::audit_key(0, &3u64, 1, 0);
        assert_noop!(
            FlPow::retry_audit_committee(RuntimeOrigin::signed(99), 0, 3, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );
        crate::AuditBeacons::<Test>::insert(key3, ([0x23; 32], 50));
        assert!(!FlPow::draw_audit_committee(0, &3u64, 1, 0));
        assert!(
            FlPow::audit_committee_members(key3).is_none(),
            "no committee: the audit stays pending, never silently passed"
        );
        assert_eq!(FlPow::audits_without_committee(), 1);
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 3), 1);
        assert!(FlPow::audit_results(0).is_empty());
        assert_noop!(
            FlPow::vote_audit(RuntimeOrigin::signed(90), 0, 3, 1, 0, true, 9_000),
            crate::Error::<Test>::LegacyAuditVoteRetired
        );
        assert_eq!(FlPow::pending_audits(0).len(), 1);

        // Committee shortage is recoverable. Retry is only permitted after
        // the delayed entropy binding exists; an unsuccessful retry preserves
        // the coverage event and every pending/escrow record.
        assert_ok!(FlPow::retry_audit_committee(
            RuntimeOrigin::signed(99),
            0,
            3,
            1,
            0
        ));
        assert!(FlPow::audit_committee_members(key3).is_none());
        assert_eq!(FlPow::audits_without_committee(), 2);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 3), 1);

        // Once the verifier pool recovers, the same permissionless call opens
        // the normal commit/reveal window without re-scheduling the audit.
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(60)));
        declare_verifier_fingerprint(60);
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(61)));
        declare_verifier_fingerprint(61);
        assert_ok!(FlPow::retry_audit_committee(
            RuntimeOrigin::signed(99),
            0,
            3,
            1,
            0
        ));
        assert_eq!(
            FlPow::audit_committee_members(key3)
                .expect("recovered committee")
                .len(),
            3
        );
        assert!(FlPow::audit_vote_commit_deadline(key3).is_some());
        assert!(FlPow::audit_vote_deadline(key3).is_some());
        assert_noop!(
            FlPow::retry_audit_committee(RuntimeOrigin::signed(99), 0, 3, 1, 0),
            crate::Error::<Test>::AuditVoteOpen
        );
    });
}

#[test]
fn audited_worker_is_excluded_before_minimum_pool_and_latch_checks() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let verifiers = bond_verifiers(3);
        let worker = verifiers[0];

        assert!(FlPow::schedule_audit(0, &worker, 1, 0, 0, 1));
        let key = crate::audit_key(0, &worker, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x44; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &worker, 1, 0));

        // Raw pool size is the configured minimum (3), but only two accounts
        // are eligible after excluding the worker. Do not open a weakened
        // two-person verifier committee or permanently close the bootstrap.
        assert!(!FlPow::delegate_fallback_closed());
        assert_eq!(
            FlPow::audit_committee_members(key)
                .expect("bootstrap snapshot")
                .into_inner(),
            vec![90, 91, 92]
        );

        // A fourth verifier makes three eligible accounts. The next audit uses
        // exactly the configured sampled committee and closes the latch.
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(63)));
        declare_verifier_fingerprint(63);
        assert!(FlPow::schedule_audit(0, &worker, 2, 0, 0, 1));
        let next_key = crate::audit_key(0, &worker, 2, 0);
        crate::AuditBeacons::<Test>::insert(next_key, ([0x45; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &worker, 2, 0));
        let sampled = FlPow::audit_committee_members(next_key).expect("sampled committee");
        assert_eq!(sampled.len(), 3);
        assert!(!sampled.contains(&worker));
        assert!(FlPow::delegate_fallback_closed());
    });
}

#[test]
fn commit_reveal_replaces_copyable_plaintext_votes() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let verifiers = bond_verifiers(3);
        let key = crate::audit_key(0, &7u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x31; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &7u64, 1, 0));

        // A non-member cannot commit.
        assert_noop!(
            FlPow::commit_audit_vote(RuntimeOrigin::signed(555), 0, 7, 1, 0, [1u8; 32]),
            crate::Error::<Test>::NotCommitteeMember
        );

        assert_eq!(FlPow::audit_vote_commit_deadline(key), Some(11));
        assert_eq!(FlPow::audit_vote_deadline(key), Some(21));

        // The plaintext ABI is retired, regardless of committee state.
        assert_noop!(
            FlPow::vote_audit(RuntimeOrigin::signed(verifiers[0]), 0, 7, 1, 0, true, 9_000),
            crate::Error::<Test>::LegacyAuditVoteRetired
        );

        // Commit, then prove that the plaintext stays hidden until every
        // committee member's opportunity to commit has closed.
        let nonce = [4u8; 32];
        let commitment =
            crate::audit_vote_commitment(&verifiers[0], &key, 0, true, 9_000, &None, &nonce);
        assert_ok!(FlPow::commit_audit_vote(
            RuntimeOrigin::signed(verifiers[0]),
            0,
            7,
            1,
            0,
            commitment
        ));
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(verifiers[0]),
                0,
                7,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditRevealPhaseNotOpen
        );
        assert!(FlPow::audit_vote_reveals(key).is_empty());

        let peer_nonce = [6u8; 32];
        let peer_commitment =
            crate::audit_vote_commitment(&verifiers[1], &key, 0, false, 1_000, &None, &peer_nonce);
        assert_ok!(FlPow::commit_audit_vote(
            RuntimeOrigin::signed(verifiers[1]),
            0,
            7,
            1,
            0,
            peer_commitment
        ));

        System::set_block_number(11);
        // The exact boundary is reveal-only: no late commitment can copy a
        // plaintext vote, while a matching earlier commitment may reveal.
        assert_noop!(
            FlPow::commit_audit_vote(RuntimeOrigin::signed(verifiers[2]), 0, 7, 1, 0, [7u8; 32]),
            crate::Error::<Test>::AuditVoteClosed
        );
        // A reveal that does not match the commitment is rejected.
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(verifiers[0]),
                0,
                7,
                1,
                0,
                false,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditVoteMismatch
        );
        // The v2 commitment also binds the snapshotted audit policy. A
        // reveal cannot be replayed after substituting another epsilon/
        // runtime policy id, even when every plaintext vote field matches.
        crate::AuditPolicySnapshots::<Test>::insert(key, 1);
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(verifiers[0]),
                0,
                7,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditVoteMismatch
        );
        crate::AuditPolicySnapshots::<Test>::insert(key, 0);
        assert_ok!(FlPow::reveal_audit_vote(
            RuntimeOrigin::signed(verifiers[0]),
            0,
            7,
            1,
            0,
            true,
            9_000,
            None,
            nonce
        ));
        assert_eq!(FlPow::audit_vote_reveals(key).len(), 1);

        // Revealing without committing is impossible.
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(verifiers[2]),
                0,
                7,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditVoteNotCommitted
        );

        // The reveal-end boundary is closed; close_audit_vote may tally from
        // this same block onward.
        System::set_block_number(21);
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(verifiers[1]),
                0,
                7,
                1,
                0,
                false,
                1_000,
                None,
                peer_nonce
            ),
            crate::Error::<Test>::AuditVoteClosed
        );
    });
}

#[test]
fn base_vote_deadlines_never_authorize_a_missing_or_empty_committee() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert!(FlPow::schedule_audit(0, &19u64, 1, 0, 0, 1));
        let key = crate::audit_key(0, &19u64, 1, 0);
        let nonce = [12u8; 32];
        let commitment = crate::audit_vote_commitment(&90u64, &key, 0, true, 9_000, &None, &nonce);
        crate::AuditVoteCommitDeadlines::<Test>::insert(key, 10);
        crate::AuditVoteDeadlines::<Test>::insert(key, 20);

        // A deadline by itself is not a voting authorization. This models a
        // failed draw or partially initialized legacy state.
        assert!(FlPow::audit_committee_members(key).is_none());
        assert_noop!(
            FlPow::commit_audit_vote(RuntimeOrigin::signed(90), 0, 19, 1, 0, commitment),
            crate::Error::<Test>::AuditNotFound
        );
        crate::AuditVoteCommits::<Test>::insert(key, 90, commitment);
        System::set_block_number(10);
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(90),
                0,
                19,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(20);
        assert_noop!(
            FlPow::close_audit_vote(RuntimeOrigin::signed(999), 0, 19, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );

        // An encoded Some(empty) marker is equally non-authoritative in spec
        // 33; current DPoS membership is never substituted dynamically.
        crate::AuditCommittees::<Test>::insert(key, BoundedVec::default());
        System::set_block_number(1);
        assert_noop!(
            FlPow::commit_audit_vote(RuntimeOrigin::signed(90), 0, 19, 1, 0, commitment),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(10);
        assert_noop!(
            FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(90),
                0,
                19,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(20);
        assert_noop!(
            FlPow::close_audit_vote(RuntimeOrigin::signed(999), 0, 19, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );

        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 19), 1);
        assert!(FlPow::audit_results(0).is_empty());
        assert!(!crate::SettledAuditVotes::<Test>::contains_key(key));
    });
}

#[test]
fn audit_reveal_digest_is_worker_owned_frozen_and_idempotent() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 19;
        const TASK: u64 = 0;
        let digest = [0xA5; 32];
        assert!(FlPow::schedule_audit(TASK, &WORKER, 1, 0, 0, 1));
        let key = crate::audit_key(TASK, &WORKER, 1, 0);

        assert_noop!(
            FlPow::commit_audit_reveal(
                RuntimeOrigin::signed(WORKER + 1),
                TASK,
                WORKER,
                1,
                0,
                digest,
            ),
            crate::Error::<Test>::WorkerMismatch
        );
        assert_noop!(
            FlPow::commit_audit_reveal(
                RuntimeOrigin::signed(WORKER),
                TASK,
                WORKER,
                1,
                0,
                [0u8; 32],
            ),
            crate::Error::<Test>::InvalidAuditRevealDigest
        );

        // A pending request alone is not enough: the immutable replay
        // context and a real committee must already be frozen.
        assert_noop!(
            FlPow::commit_audit_reveal(RuntimeOrigin::signed(WORKER), TASK, WORKER, 1, 0, digest,),
            crate::Error::<Test>::AuditNotFound
        );
        crate::AuditBeacons::<Test>::insert(key, ([0x11; 32], 50));
        crate::AuditPolicySnapshots::<Test>::insert(key, 0);
        crate::AuditCommittees::<Test>::insert(key, BoundedVec::default());
        crate::AuditVoteCommitDeadlines::<Test>::insert(key, 10);
        crate::AuditVoteDeadlines::<Test>::insert(key, 20);
        assert_noop!(
            FlPow::commit_audit_reveal(RuntimeOrigin::signed(WORKER), TASK, WORKER, 1, 0, digest,),
            crate::Error::<Test>::AuditNotFound
        );
        crate::AuditCommittees::<Test>::insert(
            key,
            BoundedVec::try_from(vec![90u64]).expect("one-member fixture fits"),
        );
        System::set_block_number(10);
        assert_noop!(
            FlPow::commit_audit_reveal(RuntimeOrigin::signed(WORKER), TASK, WORKER, 1, 0, digest,),
            crate::Error::<Test>::AuditVoteClosed
        );

        System::set_block_number(9);
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(WORKER),
            TASK,
            WORKER,
            1,
            0,
            digest,
        ));
        assert_eq!(FlPow::audit_reveal_digest(key), Some(digest));
        let committed_events = || {
            System::events()
                .iter()
                .filter(|record| {
                    matches!(
                        record.event,
                        RuntimeEvent::FlPow(crate::Event::AuditRevealCommitted { .. })
                    )
                })
                .count()
        };
        assert_eq!(committed_events(), 1);

        // Finality reconciliation can safely replay the exact transaction
        // even after the first-write window; replacement bytes can never
        // race an already-reading committee.
        System::set_block_number(21);
        crate::AuditCommittees::<Test>::remove(key);
        crate::AuditVoteCommitDeadlines::<Test>::remove(key);
        crate::AuditVoteDeadlines::<Test>::remove(key);
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(WORKER),
            TASK,
            WORKER,
            1,
            0,
            digest,
        ));
        assert_eq!(committed_events(), 1);
        assert_noop!(
            FlPow::commit_audit_reveal(
                RuntimeOrigin::signed(WORKER),
                TASK,
                WORKER,
                1,
                0,
                [0x5A; 32],
            ),
            crate::Error::<Test>::AuditRevealDigestConflict
        );
        assert_eq!(FlPow::audit_reveal_digest(key), Some(digest));
    });
}

#[test]
fn audit_policy_vote_domains_match_python_golden_vector() {
    let worker = sp_runtime::AccountId32::new([1u8; 32]);
    let voter = sp_runtime::AccountId32::new([2u8; 32]);
    let key = crate::audit_key(7, &worker, 3, 2);
    assert_eq!(
        key,
        [
            0x7c, 0x29, 0x4f, 0x79, 0x80, 0x99, 0x9b, 0x1b, 0x20, 0xdc, 0xba, 0x09, 0x74, 0xc2,
            0x14, 0x18, 0xa9, 0xa8, 0x10, 0x40, 0xed, 0x3b, 0x7c, 0x21, 0x1d, 0x14, 0x8c, 0x1e,
            0x14, 0x3d, 0xfe, 0x2f,
        ]
    );
    assert_eq!(
        crate::challenge_key(&key),
        [
            0x39, 0x6f, 0x1c, 0xc3, 0xfe, 0xbc, 0xa1, 0x40, 0xa3, 0x55, 0x03, 0x82, 0x13, 0xb8,
            0xb0, 0x07, 0x8f, 0xd9, 0x42, 0x64, 0x3f, 0x88, 0x54, 0x53, 0xe1, 0xc6, 0xdc, 0xc5,
            0x64, 0x37, 0xde, 0xea,
        ]
    );
    let commitment =
        crate::audit_vote_commitment(&voter, &key, 9, true, 9_000, &Some([3u8; 32]), &[4u8; 32]);
    assert_eq!(
        commitment,
        [
            0x93, 0xbf, 0xb4, 0xf1, 0x43, 0x84, 0x61, 0xf0, 0xb4, 0x30, 0x46, 0xaf, 0xd0, 0x89,
            0x21, 0x8d, 0x76, 0xd3, 0xfe, 0x0c, 0x1a, 0x57, 0x00, 0x04, 0x9d, 0x5f, 0xe6, 0x87,
            0xc3, 0x0c, 0x0c, 0x8f,
        ]
    );
}

#[test]
fn a_short_quorum_closes_inconclusive_and_slashes_non_revealers() {
    // "No quorum" must never read as a pass, and a member that commits but
    // never reveals is indistinguishable from withholding.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let verifiers = bond_verifiers(3);
        assert!(FlPow::schedule_audit(0, &8u64, 1, 0, 0, 1));
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 8), 1);
        let key = crate::audit_key(0, &8u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x32; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &8u64, 1, 0));
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(8),
            0,
            8,
            1,
            0,
            [0x81; 32],
        ));

        // One member commits and never reveals; nobody else votes.
        let nonce = [5u8; 32];
        let commitment =
            crate::audit_vote_commitment(&verifiers[0], &key, 0, true, 9_000, &None, &nonce);
        assert_ok!(FlPow::commit_audit_vote(
            RuntimeOrigin::signed(verifiers[0]),
            0,
            8,
            1,
            0,
            commitment
        ));
        let bond_before = TaskRegistry::verifier_bonds(verifiers[0]).expect("bonded");

        // Closing before the deadline is refused.
        assert_noop!(
            FlPow::close_audit_vote(RuntimeOrigin::signed(1), 0, 8, 1, 0),
            crate::Error::<Test>::AuditVoteOpen
        );

        System::set_block_number(500);
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(1),
            0,
            8,
            1,
            0
        ));

        assert_eq!(FlPow::inconclusive_audits(), 1);
        assert!(
            TaskRegistry::verifier_bonds(verifiers[0]).expect("still bonded") < bond_before,
            "commit-without-reveal must be slashed"
        );
        // State is drained.
        assert!(FlPow::audit_committee_members(key).is_none());
        assert!(FlPow::audit_vote_reveals(key).is_empty());
        assert!(FlPow::audit_vote_commit_deadline(key).is_none());
        assert!(FlPow::audit_vote_deadline(key).is_none());
        assert!(FlPow::audit_reveal_digest(key).is_none());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 8), 0);
        assert!(!FlPow::has_unresolved_audit_work(1, &8));
        assert!(!FlPow::has_open_audit_work(&8));
        assert!(FlPow::audit_results(0).is_empty());
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditResolved { .. })
        )));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditInconclusive { .. })
        )));
    });
}

/// Spec 55 (ADR 0092): a close that settles with quorum while a committed
/// member withheld its reveal slashes that member, and the refund counts the
/// slash.
#[test]
fn a_settled_close_charges_for_the_member_it_slashed() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        bond_verifiers(3);
        let key = crate::audit_key(0, &WORKER, 1, 0);
        assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
        crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
        let committee = FlPow::audit_committee_members(key).expect("base committee");
        assert_eq!(committee.len(), 3);
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(WORKER),
            0,
            WORKER,
            1,
            0,
            [0x47; 32],
        ));
        let votes: Vec<(u64, u16, [u8; 32])> = committee
            .iter()
            .enumerate()
            .map(|(index, voter)| (*voter, 9_000u16, [(index as u8) + 1; 32]))
            .collect();
        for (voter, score, nonce) in &votes {
            let commitment =
                crate::audit_vote_commitment(voter, &key, 0, true, *score, &None, nonce);
            assert_ok!(FlPow::commit_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                commitment
            ));
        }
        System::set_block_number(11);
        // Two of three reveal: 2/3 quorum still settles PASS.
        for (voter, score, nonce) in votes.iter().take(2) {
            assert_ok!(FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                true,
                *score,
                None,
                *nonce
            ));
        }
        let withheld = votes[2].0;
        let bond_before = Balances::reserved_balance(withheld);
        System::set_block_number(21);
        let post = FlPow::close_audit_vote(RuntimeOrigin::signed(999), 0, WORKER, 1, 0)
            .expect("close settles the verdict");
        assert!(crate::SettledAuditVotes::<Test>::contains_key(key));
        assert!(Balances::reserved_balance(withheld) < bond_before);
        assert_eq!(
            post.actual_weight,
            Some(<() as crate::weights::WeightInfo>::close_audit_settled(
                3, 3, 1
            ))
        );
        assert_ne!(
            post.actual_weight,
            Some(<() as crate::weights::WeightInfo>::close_audit_settled(
                3, 3, 0
            ))
        );
    });
}

#[test]
fn a_base_quorum_is_provisional_until_call_15_finalizes_it() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        bond_verifiers(3);
        let key = crate::audit_key(0, &WORKER, 1, 0);
        assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
        crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
        let committee = FlPow::audit_committee_members(key).expect("base committee");
        assert_eq!(committee.len(), 3);
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(WORKER),
            0,
            WORKER,
            1,
            0,
            [0x47; 32],
        ));

        let votes: Vec<(u64, u16, [u8; 32])> = committee
            .iter()
            .take(2)
            .zip([9_000u16, 8_000u16])
            .enumerate()
            .map(|(index, (voter, score))| (*voter, score, [(index as u8) + 1; 32]))
            .collect();
        for (voter, score, nonce) in &votes {
            let commitment =
                crate::audit_vote_commitment(voter, &key, 0, true, *score, &None, nonce);
            assert_ok!(FlPow::commit_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                commitment
            ));
        }
        assert_eq!(FlPow::audit_vote_commit_deadline(key), Some(11));
        assert_eq!(FlPow::audit_vote_deadline(key), Some(21));
        System::set_block_number(11);
        for (voter, score, nonce) in &votes {
            assert_ok!(FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                true,
                *score,
                None,
                *nonce
            ));
        }

        System::set_block_number(21);
        let post = FlPow::close_audit_vote(RuntimeOrigin::signed(999), 0, WORKER, 1, 0)
            .expect("close settles the verdict");
        // Spec 55 (ADR 0092): a settled close refunds to its actual size.
        assert_eq!(
            post.actual_weight,
            Some(<() as crate::weights::WeightInfo>::close_audit_settled(
                committee.len() as u32,
                2,
                0
            ))
        );
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 1);
        assert!(FlPow::audit_results(0).is_empty());
        assert_eq!(FlPow::settled_audit_score(key), Some(8_500));
        assert_eq!(FlPow::audit_reveal_digest(key), Some([0x47; 32]));
        assert_eq!(
            FlPow::settled_audit_committee(key).expect("retained full committee"),
            committee
        );
        assert!(FlPow::audit_committee_members(key).is_none());
        assert!(FlPow::audit_vote_commit_deadline(key).is_none());
        assert!(FlPow::audit_vote_deadline(key).is_none());
        assert_noop!(
            FlPow::retry_audit_committee(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditVoteOpen
        );
        assert!(FlPow::audit_committee_members(key).is_none());
        assert!(FlPow::audit_vote_commit_deadline(key).is_none());
        assert!(FlPow::audit_vote_deadline(key).is_none());
        assert_eq!(FlPow::settled_audit_score(key), Some(8_500));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditVerdictSettled {
                passed: true,
                audit_score_bps: 8_500,
                ..
            })
        )));
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditResolved { .. })
        )));

        let exiting = committee[0];
        assert!(FlPow::has_open_verifier_liability(&exiting));
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
            exiting
        )));
        assert_noop!(
            TaskRegistry::claim_unbonded_verifier(RuntimeOrigin::signed(exiting)),
            flchain_task_registry::Error::<Test>::VerifierLiabilityOutstanding
        );
        System::set_block_number(70);
        assert_noop!(
            FlPow::prune_settled_audit_votes(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditVoteOpen
        );
        System::set_block_number(71);
        assert_ok!(FlPow::prune_settled_audit_votes(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));
        assert!(!FlPow::has_open_verifier_liability(&exiting));
        assert_ok!(TaskRegistry::claim_unbonded_verifier(
            RuntimeOrigin::signed(exiting)
        ));
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 0);
        assert_eq!(FlPow::audit_results(0).len(), 1);
        assert!(FlPow::audit_results(0)[0].passed);
        assert_eq!(FlPow::audit_results(0)[0].audit_score_bps, 8_500);
        assert!(FlPow::audit_reveal_digest(key).is_none());
    });
}

#[test]
fn a_quorum_without_reveal_digest_closes_inconclusive_not_pass() {
    // spec 45 regression: before the evidence gate, a unanimous PASS vote
    // over an audit whose worker never committed a reveal digest produced
    // a determinate provisional verdict — a colluding committee could then
    // let it finalize while no honest challenger had material to dispute.
    // A determinate verdict without evidence is fabricated: it must close
    // inconclusive.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        bond_verifiers(3);
        let key = crate::audit_key(0, &WORKER, 1, 0);
        assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
        crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
        let committee = FlPow::audit_committee_members(key).expect("base committee");
        // No commit_audit_reveal: the committee "re-executed" nothing.
        assert!(FlPow::audit_reveal_digest(key).is_none());

        for (index, voter) in committee.iter().enumerate() {
            let nonce = [(index as u8) + 1; 32];
            let commitment =
                crate::audit_vote_commitment(voter, &key, 0, true, 9_000, &None, &nonce);
            assert_ok!(FlPow::commit_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                commitment
            ));
        }
        System::set_block_number(11);
        for (index, voter) in committee.iter().enumerate() {
            let nonce = [(index as u8) + 1; 32];
            assert_ok!(FlPow::reveal_audit_vote(
                RuntimeOrigin::signed(*voter),
                0,
                WORKER,
                1,
                0,
                true,
                9_000,
                None,
                nonce
            ));
        }

        System::set_block_number(21);
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));

        // Inconclusive — not a provisional PASS: nothing is retained for a
        // later window to finalize, and no verdict ever lands.
        assert_eq!(FlPow::inconclusive_audits(), 1);
        assert!(FlPow::audit_results(0).is_empty());
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 0);
        assert!(FlPow::settled_audit_score(key).is_none());
        assert!(FlPow::settled_audit_committee(key).is_none());
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditVerdictSettled { .. })
        )));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditInconclusive { .. })
        )));
    });
}

#[test]
fn a_missing_reveal_digest_is_an_attributable_worker_miss_not_free_silence() {
    // spec 47 regression: before the miss was priced, an audit-selected
    // worker that simply never submitted `commit_audit_reveal` always
    // closed INCONCLUSIVE at zero bond/reliability cost — a cheat could
    // withhold its reveal forever, absorb the withheld reward, and repeat.
    // The digest is the worker's own extrinsic inside a window this call
    // has already proved closed, so its absence is attributable: it costs
    // a bond slash, a reliability decrement, and accumulates in
    // `MissedAuditReveals`. It still must NOT become a FAIL — no
    // re-execution ever ran, so no evidence for either verdict exists.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(WORKER),
            16,
            1_000,
            9_900,
            1,
        ));
        let bond_before = named_worker_reserve(WORKER);
        assert!(bond_before > 0);
        let reliability_before = TaskRegistry::worker_capabilities(WORKER)
            .expect("registered")
            .reliability_bps;

        bond_verifiers(3);
        let key = crate::audit_key(0, &WORKER, 1, 0);
        assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
        crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
        // No commit_audit_reveal: the committee has nothing to re-execute,
        // and the whole commit window has closed by the close below.
        assert!(FlPow::audit_reveal_digest(key).is_none());

        System::set_block_number(21);
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));

        // Terminal outcome is still INCONCLUSIVE — priced as a miss, never
        // invented as a worker FAIL.
        assert_eq!(FlPow::inconclusive_audits(), 1);
        assert!(FlPow::audit_results(0).is_empty());
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 0);

        // The attributable half of the close: counter, reliability, bond.
        assert_eq!(FlPow::missed_audit_reveals(WORKER), 1);
        assert_eq!(
            named_worker_reserve(WORKER),
            bond_before - bond_before / 10,
            "MissedAuditRevealSlashBps (1000bps) of the reserved bond burned"
        );
        assert!(
            TaskRegistry::worker_capabilities(WORKER)
                .expect("registered")
                .reliability_bps
                < reliability_before,
            "a miss feeds the same reliability EMA as a failed audit"
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditRevealMissed {
                worker: WORKER,
                misses: 1,
                ..
            })
        )));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditInconclusive { .. })
        )));
    });
}

#[test]
fn a_present_digest_with_no_quorum_stays_a_pure_inconclusive() {
    // The OTHER inconclusive subpath is not attributable and must stay
    // penalty-free: the digest was committed on chain, but the committee
    // could not fetch/re-execute the envelope — off-chain transport state,
    // never worker evidence. Only the missing-digest case may charge the
    // worker.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(WORKER),
            16,
            1_000,
            9_900,
            1,
        ));
        let bond_before = named_worker_reserve(WORKER);
        let reliability_before = TaskRegistry::worker_capabilities(WORKER)
            .expect("registered")
            .reliability_bps;

        bond_verifiers(3);
        let key = crate::audit_key(0, &WORKER, 1, 0);
        assert!(FlPow::schedule_audit(0, &WORKER, 1, 0, 0, 1));
        crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &WORKER, 1, 0));
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(WORKER),
            0,
            WORKER,
            1,
            0,
            [0x47; 32],
        ));
        // Nobody votes: the reveal could not be re-executed, but the digest
        // commitment itself landed — infrastructure inconclusive.
        System::set_block_number(21);
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));

        // Retain a real transcript-bound commitment so the old requeue path
        // would be reachable (rather than failing for missing metadata).
        setup_worker1_v1_task(&test_vrf_keypair());
        let mut retained = worker1_shard0_commitment(&test_vrf_keypair());
        retained.worker = WORKER;
        retained.transcript_meta = Some(valid_transcript_meta(retained.num_steps));
        crate::VerifiedCommitments::<Test>::mutate(0, |entries| {
            entries.try_push(retained).unwrap()
        });
        // A later MAD alarm must not start another audit under this key.
        assert_ok!(FlPow::request_anomaly_audit(0, &WORKER, 1, 0));
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert!(crate::InconclusiveAuditKeys::<Test>::contains_key(key));
        assert_eq!(FlPow::inconclusive_audits(), 1);
        assert_eq!(
            FlPow::missed_audit_reveals(WORKER),
            0,
            "a committed digest is never a worker miss"
        );
        assert_eq!(named_worker_reserve(WORKER), bond_before);
        assert_eq!(
            TaskRegistry::worker_capabilities(WORKER)
                .expect("registered")
                .reliability_bps,
            reliability_before
        );
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditRevealMissed { .. })
        )));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditInconclusive { .. })
        )));
    });
}

#[test]
fn repeated_reveal_misses_accumulate_across_audits() {
    // The counter is what turns "one unlucky window" into a priced pattern:
    // each audited epoch that the worker leaves silent burns another
    // `MissedAuditRevealSlashBps` of the remaining bond and keeps dragging
    // the reliability EMA down.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(WORKER),
            16,
            1_000,
            9_900,
            1,
        ));
        let bond_at_start = named_worker_reserve(WORKER);
        bond_verifiers(3);

        for (index, epoch) in [1u32, 2].into_iter().enumerate() {
            // Each draw opens a fresh 20-block window; close it from just
            // past its own reveal deadline.
            System::set_block_number(1 + 20 * index as u64);
            let key = crate::audit_key(0, &WORKER, epoch, 0);
            assert!(FlPow::schedule_audit(0, &WORKER, epoch, 0, 0, 1));
            crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
            assert!(FlPow::draw_audit_committee(0, &WORKER, epoch, 0));
            System::set_block_number(21 + 20 * index as u64);
            assert_ok!(FlPow::close_audit_vote(
                RuntimeOrigin::signed(999),
                0,
                WORKER,
                epoch,
                0
            ));
        }

        assert_eq!(FlPow::missed_audit_reveals(WORKER), 2);
        assert_eq!(FlPow::inconclusive_audits(), 2);
        let bond_after_two = named_worker_reserve(WORKER);
        // The standalone observer fallback takes 10% each time: 1000 -> 900 -> 810.
        // Production rewards additionally shares the offence escalation.
        assert!(bond_after_two < bond_at_start - bond_at_start / 10);
        assert_eq!(
            TaskRegistry::worker_capabilities(WORKER)
                .expect("registered")
                .reliability_bps,
            // 5000 -> 4375 -> 3828 under the 1/8 EMA toward zero.
            ((5_000u32 * 7 / 8) * 7 / 8) as u16
        );
        assert_eq!(
            System::events()
                .iter()
                .filter(|record| matches!(
                    record.event,
                    RuntimeEvent::FlPow(crate::Event::AuditRevealMissed { .. })
                ))
                .count(),
            2
        );
    });
}

// --- P2a PoTT binding (docs/FLPOW_SECURITY.md S1) -----------------------

fn pott_context(
    task: &TrainingTaskData<Vec<u8>, Vec<u64>>,
    vrf_pair: &sp_core::sr25519::Pair,
) -> VerificationContext {
    use sp_core::Pair as _;
    VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
            vrf_public_key: Some(vrf_pair.public().0),
        }),
        task_id: task.id,
        ..VerificationContext::default()
    }
}

fn pott_commitment(
    num_steps: u32,
    meta: Option<crate::TrainingTranscriptMetaData>,
) -> (
    GradientCommitmentData<Vec<u8>>,
    TrainingTaskData<Vec<u8>, Vec<u64>>,
    VerificationContext,
) {
    let params = TestShards::demo(4, 3);
    let task = task(&params);
    let worker = b"worker-pott".to_vec();
    let vrf_pair = test_vrf_keypair();
    let block_hash = [9u8; 32];
    let vrf_data = make_vrf_output(&vrf_pair, task.id, task.epoch, 0, &block_hash);
    let mut commitment = encode_commitment(&task, worker, 0, num_steps, vrf_data);
    commitment.transcript_meta = meta;
    let context = pott_context(&task, &vrf_pair);
    (commitment, task, context)
}

fn valid_transcript_meta(num_leaves: u32) -> crate::TrainingTranscriptMetaData {
    crate::TrainingTranscriptMetaData {
        training_commitment: [11u8; 32],
        transcript_root: [22u8; 32],
        num_leaves,
        scale_log2: 16,
    }
}

#[test]
fn transcript_meta_is_optional_until_the_chain_requires_it() {
    // The rollout property: a pre-PoTT commitment still verifies while
    // RequireTranscript is off, and is rejected the moment it is on. A chain
    // running with it off has NO compute-integrity guarantee — the audit path
    // must score such a round as a failure, not a pass.
    let (commitment, task, context) = pott_commitment(60, None);
    assert!(verify_commitment(&commitment, &task, &context).is_ok());

    let strict = VerificationContext {
        require_transcript: true,
        ..context
    };
    assert_eq!(
        verify_commitment(&commitment, &task, &strict).unwrap_err(),
        crate::VerificationError::TranscriptMetaMissing
    );
}

#[test]
fn transcript_leaf_count_must_match_the_declared_steps() {
    // THE load-bearing check. The audit derives step indices modulo the leaf
    // count, so a worker paid and difficulty-scored for 60 steps while
    // recording 5 leaves would only ever be probed over those 5 — the audited
    // fraction m/k silently becomes 100% of a trajectory 8% as long as the one
    // it was paid for.
    let (commitment, task, context) = pott_commitment(60, Some(valid_transcript_meta(5)));
    assert_eq!(
        verify_commitment(&commitment, &task, &context).unwrap_err(),
        crate::VerificationError::TranscriptMetaInvalid
    );

    let (ok, task, context) = pott_commitment(60, Some(valid_transcript_meta(60)));
    assert!(verify_commitment(&ok, &task, &context).is_ok());
}

#[test]
fn degenerate_transcript_meta_is_rejected() {
    for meta in [
        crate::TrainingTranscriptMetaData {
            training_commitment: [0u8; 32],
            ..valid_transcript_meta(60)
        },
        crate::TrainingTranscriptMetaData {
            transcript_root: [0u8; 32],
            ..valid_transcript_meta(60)
        },
        // scale_log2 bounds the audit tolerance from below (a perturbation
        // under 2^-s is invisible to a state hash), so a degenerate grid
        // would hand the adversary unbounded per-coordinate freedom.
        crate::TrainingTranscriptMetaData {
            scale_log2: 1,
            ..valid_transcript_meta(60)
        },
        crate::TrainingTranscriptMetaData {
            scale_log2: 200,
            ..valid_transcript_meta(60)
        },
    ] {
        let (commitment, task, context) = pott_commitment(60, Some(meta));
        assert_eq!(
            verify_commitment(&commitment, &task, &context).unwrap_err(),
            crate::VerificationError::TranscriptMetaInvalid
        );
    }
}

#[test]
fn num_samples_cannot_exceed_the_committed_step_batch_budget() {
    // MED: `num_samples` is the reward-side contribution weight, and the only
    // previous bounds were `MaxSamplesPerRound` and the dataset commitment's
    // `n_records` — both unlinkable from how much the worker actually
    // trained. Once the PoTT binding is present, `num_leaves` provably equals
    // `num_steps`, and the audit's reveal budget already implies a per-step
    // batch ceiling (`MAX_AUDIT_RECORDS_PER_ROUND` records; a round whose
    // per-step batch exceeds it can never build a reveal), so the claimed
    // sample count may not exceed `num_leaves * MaxBatchSizePerStep`.
    let (mut commitment, task, context) = pott_commitment(60, Some(valid_transcript_meta(60)));
    let context = VerificationContext {
        max_batch_size_per_step: 256,
        ..context
    };
    let budget = 60u32 * 256;

    commitment.num_samples = budget + 1;
    assert_eq!(
        verify_commitment(&commitment, &task, &context).unwrap_err(),
        crate::VerificationError::NumSamplesExceedsStepBudget
    );

    // At the bound it still passes.
    commitment.num_samples = budget;
    assert!(verify_commitment(&commitment, &task, &context).is_ok());

    // Without the PoTT binding the check does not apply: the commitment is
    // bounded only by `max_samples_per_round` (and, on a RequireTranscript
    // chain, rejected earlier as TranscriptMetaMissing).
    let (mut legacy, task, context) = pott_commitment(60, None);
    let context = VerificationContext {
        max_batch_size_per_step: 256,
        ..context
    };
    legacy.num_samples = budget + 1;
    assert!(verify_commitment(&legacy, &task, &context).is_ok());
    let strict = VerificationContext {
        require_transcript: true,
        ..context
    };
    assert_eq!(
        verify_commitment(&legacy, &task, &strict).unwrap_err(),
        crate::VerificationError::TranscriptMetaMissing
    );
}

// --- P2b: audited step selection ----------------------------------------

#[test]
fn audit_step_indices_match_the_python_twin() {
    // CROSS-LANGUAGE VECTORS, generated from
    // `fl/flchain_fl/pott.py::derive_audit_steps`. The worker builds its
    // reveal from the Python side and the chain decides what was in scope; if
    // these drift, an honest worker reveals steps nobody asked for and is
    // slashed. Regenerate BOTH sides together or not at all.
    assert_eq!(
        crate::audit_step_indices(&[0x01u8; 32], 50, 3),
        vec![20, 23, 34]
    );
    assert_eq!(
        crate::audit_step_indices(&[0xabu8; 32], 500, 3),
        vec![192, 358, 479]
    );
    assert_eq!(
        crate::audit_step_indices(&[0x00u8; 32], 7, 5),
        vec![0, 1, 2, 4, 5]
    );
    // More steps requested than leaves: clamped, never a panic or a repeat.
    assert_eq!(crate::audit_step_indices(&[0xffu8; 32], 1, 3), vec![0]);
}

#[test]
fn audit_steps_are_distinct_and_beacon_dependent() {
    let a = crate::audit_step_indices(&[0x11u8; 32], 500, 5);
    let b = crate::audit_step_indices(&[0x12u8; 32], 500, 5);
    assert_eq!(a.len(), 5);
    assert!(a.windows(2).all(|w| w[0] < w[1]), "distinct and ascending");
    assert_ne!(a, b, "a different beacon must probe different steps");
    // Degenerate inputs return nothing rather than panicking: a commitment
    // with no transcript has no steps to probe, and that is UNAUDITABLE —
    // scored as a failure by the caller, never as a pass.
    assert!(crate::audit_step_indices(&[0u8; 32], 0, 3).is_empty());
    assert!(crate::audit_step_indices(&[0u8; 32], 10, 0).is_empty());
}

#[test]
fn delayed_beacon_pins_the_audited_steps_for_every_drawn_audit() {
    // The steps MUST come from the delayed beacon, not from anything
    // available at submission time. Otherwise a worker able to derive the
    // indices while building its commitment could fabricate every step except
    // the probed ones.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let worker = 42u64;
        let key = crate::audit_key(0, &worker, 1, 0);
        assert!(FlPow::audit_beacon(key).is_none());
        assert!(FlPow::audit_steps_for(0, &worker, 1, 0).is_none());

        // Pin as the resolution pass does, with a transcript of 50 leaves.
        crate::AuditBeacons::<Test>::insert(key, ([0x01u8; 32], 50u32));
        assert_eq!(
            FlPow::audit_steps_for(0, &worker, 1, 0),
            Some(vec![20, 23, 34])
        );

        // A commitment with NO PoTT binding pins num_leaves = 0, and that is
        // unauditable — `None`, not an empty "everything passed" set.
        crate::AuditBeacons::<Test>::insert(key, ([0x01u8; 32], 0u32));
        assert!(FlPow::audit_steps_for(0, &worker, 1, 0).is_none());
    });
}

// --- Retired S4 norm telemetry ------------------------------------------

#[test]
fn legacy_cohort_data_is_drained_without_scheduling_an_audit() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const TASK: u64 = 0;
        // Pre-upgrade storage may contain an obvious outlier. It is still
        // worker-selected telemetry and therefore cannot be security input.
        crate::CohortState::<Test>::mutate((TASK, 1u32, 0u16), |entries| {
            entries.try_push((1u64, 9_000_000u128)).unwrap();
            for worker in 2u64..=7 {
                entries.try_push((worker, 1_000 + worker as u128)).unwrap();
            }
        });
        assert!(FlPow::pending_audits(TASK).is_empty());

        let flagged = FlPow::sweep_cohort_anomalies(TASK, 1, 0);
        assert_eq!(flagged, 0);
        assert!(FlPow::pending_audits(TASK).is_empty());
        assert!(FlPow::cohort_norms((TASK, 1u32, 0u16)).is_empty());
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::CohortAnomaliesFlagged { .. })
        )));
    });
}

#[test]
fn sweeping_an_epoch_drains_its_cohort_index() {
    // CohortState is keyed by epoch, so without the drain it grows without
    // bound for the life of the chain.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        crate::CohortState::<Test>::mutate((0u64, 1u32, 0u16), |entries| {
            for worker in 1u64..=8 {
                entries.try_push((worker, 1_000 + worker as u128)).unwrap();
            }
        });
        crate::CohortState::<Test>::mutate((0u64, 2u32, 0u16), |entries| {
            entries.try_push((1u64, 1_000u128)).unwrap();
        });

        FlPow::sweep_task_cohorts(0, 1);
        assert!(
            FlPow::cohort_norms((0u64, 1u32, 0u16)).is_empty(),
            "the swept task epoch must be drained",
        );
        assert_eq!(
            FlPow::cohort_norms((0u64, 2u32, 0u16)).len(),
            1,
            "a LATER epoch's cohort must survive the sweep",
        );
    });
}

// === S3.3: verdict fraud proofs ==========================================

/// Store the complete provisional state that `close_audit_vote` leaves for a
/// later call 15 or challenge adjudication.
fn settle_verdict_with_committee(
    worker: u64,
    verdict: bool,
    voters: &[(u64, bool)],
    committee: &[u64],
) -> [u8; 32] {
    let key = crate::audit_key(0, &worker, 1, 0);
    assert!(
        voters.iter().all(|(voter, _)| committee.contains(voter)),
        "every reveal must belong to the retained base committee"
    );
    let votes: Vec<(u64, bool)> = voters.to_vec();
    crate::SettledAuditVotes::<Test>::insert(
        key,
        (
            verdict,
            BoundedVec::try_from(votes).expect("committee fits"),
            System::block_number() + 50,
        ),
    );
    crate::SettledAuditScores::<Test>::insert(key, if verdict { 9_000 } else { 1_000 });
    crate::SettledAuditCommittees::<Test>::insert(
        key,
        BoundedVec::try_from(committee.to_vec()).expect("committee fits"),
    );
    crate::AuditPolicySnapshots::<Test>::insert(key, 0);
    crate::AuditBeacons::<Test>::insert(key, ([0x55; 32], 50));
    // spec 45: a settled verdict implies the worker's reveal digest was
    // committed — the evidence gate refuses determinate verdicts without it.
    crate::AuditRevealDigests::<Test>::insert(key, [0x47; 32]);
    assert!(FlPow::schedule_audit(
        0,
        &worker,
        1,
        0,
        0,
        System::block_number()
    ));
    key
}

fn settle_verdict(worker: u64, verdict: bool, voters: &[(u64, bool)]) -> [u8; 32] {
    let committee: Vec<u64> = voters.iter().map(|(voter, _)| *voter).collect();
    settle_verdict_with_committee(worker, verdict, voters, &committee)
}

fn cast_challenge_votes(worker: u64, committee: &[u64], verdict: bool) {
    let base = crate::audit_key(0, &worker, 1, 0);
    let challenge = crate::challenge_key(&base);
    let votes: Vec<(u64, [u8; 32])> = committee
        .iter()
        .enumerate()
        .map(|(index, voter)| (*voter, [(index as u8).saturating_add(1); 32]))
        .collect();
    for (voter, nonce) in &votes {
        let commitment =
            crate::audit_vote_commitment(voter, &challenge, 0, verdict, 0, &None, nonce);
        assert_ok!(FlPow::commit_audit_challenge_vote(
            RuntimeOrigin::signed(*voter),
            0,
            worker,
            1,
            0,
            commitment,
        ));
    }
    let commit_deadline =
        FlPow::audit_vote_commit_deadline(challenge).expect("open challenge has a commit deadline");
    System::set_block_number(commit_deadline);
    for (voter, nonce) in &votes {
        assert_ok!(FlPow::reveal_audit_challenge_vote(
            RuntimeOrigin::signed(*voter),
            0,
            worker,
            1,
            0,
            verdict,
            0,
            None,
            *nonce,
        ));
    }
}

#[test]
fn challenge_vote_deadlines_never_authorize_a_missing_or_empty_committee() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 46;
        let base = settle_verdict(WORKER, true, &[(6, true), (7, true)]);
        let challenge = crate::challenge_key(&base);
        crate::AuditChallenges::<Test>::insert(base, (8, true));
        crate::AuditVoteCommitDeadlines::<Test>::insert(challenge, 10);
        crate::AuditVoteDeadlines::<Test>::insert(challenge, 20);
        let nonce = [13u8; 32];
        let commitment =
            crate::audit_vote_commitment(&90u64, &challenge, 0, false, 0, &None, &nonce);

        assert!(FlPow::audit_committee_members(challenge).is_none());
        assert_noop!(
            FlPow::commit_audit_challenge_vote(
                RuntimeOrigin::signed(90),
                0,
                WORKER,
                1,
                0,
                commitment
            ),
            crate::Error::<Test>::AuditNotFound
        );
        crate::AuditVoteCommits::<Test>::insert(challenge, 90, commitment);
        System::set_block_number(10);
        assert_noop!(
            FlPow::reveal_audit_challenge_vote(
                RuntimeOrigin::signed(90),
                0,
                WORKER,
                1,
                0,
                false,
                0,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(20);
        assert_noop!(
            FlPow::close_audit_challenge(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );

        crate::AuditCommittees::<Test>::insert(challenge, BoundedVec::default());
        System::set_block_number(1);
        assert_noop!(
            FlPow::commit_audit_challenge_vote(
                RuntimeOrigin::signed(90),
                0,
                WORKER,
                1,
                0,
                commitment
            ),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(10);
        assert_noop!(
            FlPow::reveal_audit_challenge_vote(
                RuntimeOrigin::signed(90),
                0,
                WORKER,
                1,
                0,
                false,
                0,
                None,
                nonce
            ),
            crate::Error::<Test>::AuditNotFound
        );
        System::set_block_number(20);
        assert_noop!(
            FlPow::close_audit_challenge(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );

        assert!(crate::AuditChallenges::<Test>::contains_key(base));
        assert!(crate::SettledAuditVotes::<Test>::contains_key(base));
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 1);
        assert!(FlPow::audit_results(0).is_empty());
    });
}

#[test]
fn settled_audit_votes_are_permissionlessly_prunable_only_after_challenge_window() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 41;
        let key = settle_verdict(WORKER, true, &[(6, true), (7, true)]);
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 1);

        System::set_block_number(50);
        assert_noop!(
            FlPow::prune_settled_audit_votes(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditVoteOpen
        );
        assert!(crate::SettledAuditVotes::<Test>::contains_key(key));
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert!(FlPow::audit_results(0).is_empty());

        System::set_block_number(51);
        assert_ok!(FlPow::prune_settled_audit_votes(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));
        assert!(!crate::SettledAuditVotes::<Test>::contains_key(key));
        assert!(FlPow::settled_audit_score(key).is_none());
        assert!(FlPow::settled_audit_committee(key).is_none());
        assert!(FlPow::audit_beacon(key).is_none());
        assert!(FlPow::audit_policy_snapshot(key).is_none());
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, WORKER), 0);
        assert_eq!(FlPow::audit_results(0).len(), 1);
        assert!(FlPow::audit_results(0)[0].passed);
        assert_eq!(FlPow::audit_results(0)[0].audit_score_bps, 9_000);
        assert_eq!(
            System::events()
                .iter()
                .filter(|record| matches!(
                    record.event,
                    RuntimeEvent::FlPow(crate::Event::AuditResolved { .. })
                ))
                .count(),
            1,
            "call 15 must apply the provisional verdict exactly once"
        );
        assert_noop!(
            FlPow::prune_settled_audit_votes(RuntimeOrigin::signed(999), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );
        assert_eq!(
            FlPow::unresolved_audits_by_epoch_worker(1, WORKER),
            0,
            "a duplicate terminal call must not decrement another audit"
        );
    });
}

#[test]
fn challenge_votes_reach_the_challenge_key_through_public_calls() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 45;
        let verifiers = bond_verifiers(12);
        settle_verdict(WORKER, true, &[(verifiers[6], true), (verifiers[7], true)]);
        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(verifiers[0]),
            0,
            WORKER,
            1,
            0,
        ));
        let base = crate::audit_key(0, &WORKER, 1, 0);
        let challenge = crate::challenge_key(&base);
        let committee = FlPow::audit_committee_members(challenge).expect("challenge committee");
        assert!(committee.len() >= 3);
        let voter = committee[0];
        let peer = committee[1];
        let late = committee[2];
        let nonce = [9u8; 32];
        let commitment =
            crate::audit_vote_commitment(&voter, &challenge, 0, false, 0, &None, &nonce);

        assert_ok!(FlPow::commit_audit_challenge_vote(
            RuntimeOrigin::signed(voter),
            0,
            WORKER,
            1,
            0,
            commitment,
        ));
        assert!(crate::AuditVoteCommits::<Test>::contains_key(
            challenge, voter
        ));
        assert!(!crate::AuditVoteCommits::<Test>::contains_key(base, voter));
        assert_noop!(
            FlPow::reveal_audit_challenge_vote(
                RuntimeOrigin::signed(voter),
                0,
                WORKER,
                1,
                0,
                false,
                0,
                None,
                nonce,
            ),
            crate::Error::<Test>::AuditRevealPhaseNotOpen
        );
        assert!(crate::AuditVoteReveals::<Test>::get(challenge).is_empty());

        let peer_nonce = [10u8; 32];
        let peer_commitment =
            crate::audit_vote_commitment(&peer, &challenge, 0, true, 0, &None, &peer_nonce);
        assert_ok!(FlPow::commit_audit_challenge_vote(
            RuntimeOrigin::signed(peer),
            0,
            WORKER,
            1,
            0,
            peer_commitment,
        ));

        let commit_deadline =
            FlPow::audit_vote_commit_deadline(challenge).expect("challenge commit deadline");
        let reveal_deadline =
            FlPow::audit_vote_deadline(challenge).expect("challenge reveal deadline");
        assert_eq!(commit_deadline, 11);
        assert_eq!(reveal_deadline, 21);
        System::set_block_number(commit_deadline);
        assert_noop!(
            FlPow::commit_audit_challenge_vote(
                RuntimeOrigin::signed(late),
                0,
                WORKER,
                1,
                0,
                [11u8; 32],
            ),
            crate::Error::<Test>::AuditVoteClosed
        );
        assert_ok!(FlPow::reveal_audit_challenge_vote(
            RuntimeOrigin::signed(voter),
            0,
            WORKER,
            1,
            0,
            false,
            0,
            None,
            nonce,
        ));
        assert_eq!(crate::AuditVoteReveals::<Test>::get(challenge).len(), 1);
        assert!(crate::AuditVoteReveals::<Test>::get(base).is_empty());

        System::set_block_number(reveal_deadline);
        assert_noop!(
            FlPow::reveal_audit_challenge_vote(
                RuntimeOrigin::signed(peer),
                0,
                WORKER,
                1,
                0,
                true,
                0,
                None,
                peer_nonce,
            ),
            crate::Error::<Test>::AuditVoteClosed
        );
    });
}

#[test]
fn challenge_draw_is_fixed_to_the_base_beacon_and_excludes_the_full_base_committee() {
    let draw_at = |open_at: u64| {
        let mut selected = Vec::new();
        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            const WORKER: u64 = 41;
            let verifiers = bond_verifiers(24);
            let challenger = verifiers[0];
            let full_base = &verifiers[6..13];
            let key = settle_verdict_with_committee(
                WORKER,
                true,
                &[(full_base[0], true), (full_base[1], true)],
                full_base,
            );

            System::set_block_number(open_at);
            assert_ok!(FlPow::challenge_audit_verdict(
                RuntimeOrigin::signed(challenger),
                0,
                WORKER,
                1,
                0
            ));
            selected = FlPow::audit_committee_members(crate::challenge_key(&key))
                .expect("challenge committee")
                .into_inner();
            assert_eq!(
                selected.len(),
                full_base.len() * 2,
                "the target derives from the complete base committee"
            );
            assert!(!selected.contains(&challenger));
            assert!(
                full_base.iter().all(|member| !selected.contains(member)),
                "withholding base members must be excluded alongside revealers"
            );
        });
        selected
    };

    // Opening at a different block cannot grind a different committee: the
    // draw uses the retained base beacon plus the attempt number, not current
    // block entropy.
    assert_eq!(draw_at(2), draw_at(40));
}

#[test]
fn an_overturned_verdict_slashes_the_majority_that_backed_it_but_not_dissenters() {
    // THE property S3.3 exists for: the committee becomes ACCOUNTABLE, not
    // merely trusted. A colluding majority can still lie — but no longer
    // undetectably or for free.
    //
    // The asymmetry matters as much as the slash: a voter who dissented from
    // the wrong verdict keeps its bond, which is what makes being an honest
    // minority safe rather than merely brave.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 42;
        let verifiers = bond_verifiers(12);
        let challenger = verifiers[0];
        // The original committee: three said PASS (wrongly), one dissented.
        let wrong = verifiers[6];
        let also_wrong = verifiers[7];
        let dissenter = verifiers[8];
        settle_verdict(
            WORKER,
            true,
            &[(wrong, true), (also_wrong, true), (dissenter, false)],
        );
        let key = crate::audit_key(0, &WORKER, 1, 0);
        crate::AuditRevealDigests::<Test>::insert(key, [0x93; 32]);
        assert!(FlPow::has_unresolved_task_work(0));

        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(challenger),
            0,
            WORKER,
            1,
            0
        ));
        assert_eq!(FlPow::open_audit_challenges(0).len(), 1);
        assert!(FlPow::has_unresolved_task_work(0));
        assert_eq!(FlPow::audit_reveal_digest(key), Some([0x93; 32]));

        // The challenge committee reaches the OPPOSITE verdict.
        let challenge = crate::challenge_key(&key);
        let committee = FlPow::audit_committee_members(challenge).expect("committee drawn");
        assert!(
            !committee.contains(&wrong) && !committee.contains(&dissenter),
            "the original voters must not review themselves",
        );
        cast_challenge_votes(WORKER, committee.as_slice(), false);
        System::set_block_number(System::block_number() + 100);

        let before = |who: u64| TaskRegistry::verifier_bonds(who).expect("bonded");
        let (wrong_before, dissent_before) = (before(wrong), before(dissenter));
        assert_ok!(FlPow::close_audit_challenge(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));

        assert!(
            TaskRegistry::verifier_bonds(wrong).expect("bonded") < wrong_before,
            "a voter who backed the overturned verdict must be slashed",
        );
        assert_eq!(
            TaskRegistry::verifier_bonds(dissenter).expect("bonded"),
            dissent_before,
            "a DISSENTING voter must keep its bond",
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::AuditChallengeResolved {
                upheld: Some(false),
                ..
            })
        )));
        assert!(FlPow::open_audit_challenges(0).is_empty());
        assert!(FlPow::audit_beacon(key).is_none());
        assert!(FlPow::audit_policy_snapshot(key).is_none());
        assert!(FlPow::audit_reveal_digest(key).is_none());
        assert!(FlPow::pending_audits(0).is_empty());
        assert!(!FlPow::has_unresolved_task_work(0));
        assert_eq!(FlPow::audit_results(0).len(), 1);
        assert!(!FlPow::audit_results(0)[0].passed);
        assert_eq!(
            System::events()
                .iter()
                .filter(|record| matches!(
                    record.event,
                    RuntimeEvent::FlPow(crate::Event::AuditResolved { .. })
                ))
                .count(),
            1,
            "the challenge must notify the observer exactly once"
        );
    });
}

#[test]
fn a_failed_challenge_slashes_the_challenger() {
    // Without this a wrong challenge is free, and griefing every honest
    // committee costs nothing.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 43;
        let verifiers = bond_verifiers(12);
        let challenger = verifiers[0];
        settle_verdict(WORKER, true, &[(verifiers[6], true), (verifiers[7], true)]);

        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(challenger),
            0,
            WORKER,
            1,
            0
        ));
        let challenge = crate::challenge_key(&crate::audit_key(0, &WORKER, 1, 0));
        let committee = FlPow::audit_committee_members(challenge).expect("committee drawn");
        // The challenge committee UPHOLDS the original verdict through the
        // real public commit/reveal calls (not direct storage injection).
        cast_challenge_votes(WORKER, committee.as_slice(), true);
        System::set_block_number(System::block_number() + 100);

        let before = TaskRegistry::verifier_bonds(challenger).expect("bonded");
        assert_ok!(FlPow::close_audit_challenge(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));
        assert!(
            TaskRegistry::verifier_bonds(challenger).expect("bonded") < before,
            "a failed challenge must cost the challenger",
        );
        assert_eq!(FlPow::audit_results(0).len(), 1);
        assert!(FlPow::audit_results(0)[0].passed);
    });
}

#[test]
fn inconclusive_challenges_rotate_once_then_finalize_the_base_verdict() {
    // Failing to reach quorum is not evidence about who was right. Slashing
    // on it would punish verifier UNAVAILABILITY, which is a liveness
    // problem, not a fraud one.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 44;
        let verifiers = bond_verifiers(24);
        let first_challenger = verifiers[0];
        let second_challenger = verifiers[1];
        let original = verifiers[6];
        let key = settle_verdict(WORKER, true, &[(original, true)]);
        assert!(FlPow::has_unresolved_task_work(0));

        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(first_challenger),
            0,
            WORKER,
            1,
            0
        ));
        let challenge = crate::challenge_key(&key);
        let first_committee = FlPow::audit_committee_members(challenge)
            .expect("first challenge committee")
            .into_inner();
        assert_eq!(FlPow::audit_challenge_attempts(key), 1);

        // No commits or reveals: quorum is never reached, but infrastructure
        // uncertainty is not evidence against the challenger.
        System::set_block_number(21);
        let first_before =
            TaskRegistry::verifier_bonds(first_challenger).expect("bonded challenger");
        let original_before = TaskRegistry::verifier_bonds(original).expect("bonded original");
        assert_ok!(FlPow::close_audit_challenge(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));
        assert_eq!(
            TaskRegistry::verifier_bonds(first_challenger).expect("bonded"),
            first_before
        );
        assert_eq!(
            TaskRegistry::verifier_bonds(original).expect("bonded"),
            original_before
        );
        assert!(crate::SettledAuditVotes::<Test>::contains_key(key));
        assert!(FlPow::settled_audit_score(key).is_some());
        assert!(FlPow::settled_audit_committee(key).is_some());
        assert!(FlPow::audit_beacon(key).is_some());
        assert!(FlPow::audit_policy_snapshot(key).is_some());
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert!(FlPow::has_unresolved_task_work(0));
        assert!(FlPow::audit_results(0).is_empty());
        assert!(FlPow::open_audit_challenges(0).is_empty());

        assert!(FlPow::has_open_verifier_liability(&first_challenger));
        for member in &first_committee {
            assert_eq!(crate::OpenVerifierLiabilities::<Test>::get(member), 1);
        }

        // The retry keeps the base beacon fixed but mixes the retained
        // attempt counter into the draw, so it does not simply summon the
        // same unavailable committee again.
        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(second_challenger),
            0,
            WORKER,
            1,
            0
        ));
        assert!(FlPow::has_unresolved_task_work(0));
        let second_committee = FlPow::audit_committee_members(challenge)
            .expect("retry challenge committee")
            .into_inner();
        assert_ne!(second_committee, first_committee);
        assert_eq!(FlPow::audit_challenge_attempts(key), 2);

        System::set_block_number(41);
        let second_before =
            TaskRegistry::verifier_bonds(second_challenger).expect("bonded challenger");
        assert_ok!(FlPow::close_audit_challenge(
            RuntimeOrigin::signed(999),
            0,
            WORKER,
            1,
            0
        ));
        assert_eq!(
            TaskRegistry::verifier_bonds(second_challenger).expect("bonded"),
            second_before,
            "an exhausted inconclusive retry must not slash its challenger"
        );
        assert_eq!(
            TaskRegistry::verifier_bonds(original).expect("bonded"),
            original_before
        );

        assert!(!FlPow::has_open_verifier_liability(&first_challenger));
        assert!(!FlPow::has_open_verifier_liability(&second_challenger));
        for member in first_committee.iter().chain(second_committee.iter()) {
            assert!(!FlPow::has_open_verifier_liability(member));
        }

        // The bounded retry budget guarantees termination by applying the
        // retained base provisional result exactly once.
        assert!(FlPow::pending_audits(0).is_empty());
        assert!(!FlPow::has_unresolved_task_work(0));
        assert_eq!(FlPow::audit_results(0).len(), 1);
        assert!(FlPow::audit_results(0)[0].passed);
        assert_eq!(FlPow::audit_results(0)[0].audit_score_bps, 9_000);
        assert!(!crate::SettledAuditVotes::<Test>::contains_key(key));
        assert!(FlPow::settled_audit_score(key).is_none());
        assert!(FlPow::settled_audit_committee(key).is_none());
        assert!(FlPow::audit_beacon(key).is_none());
        assert!(FlPow::audit_policy_snapshot(key).is_none());
        assert_eq!(FlPow::audit_challenge_attempts(key), 0);
        assert!(FlPow::open_audit_challenges(0).is_empty());
        assert_eq!(
            System::events()
                .iter()
                .filter(|record| matches!(
                    record.event,
                    RuntimeEvent::FlPow(crate::Event::AuditResolved { .. })
                ))
                .count(),
            1,
            "the Rewards observer is reached only through one finalize_audit"
        );
        assert_noop!(
            FlPow::challenge_audit_verdict(RuntimeOrigin::signed(verifiers[2]), 0, WORKER, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );
    });
}

#[test]
fn only_a_bonded_non_audited_party_may_challenge_and_only_once() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 45;
        let verifiers = bond_verifiers(12);
        settle_verdict(WORKER, true, &[(verifiers[6], true)]);

        // Not a bonded verifier: the bond is what makes a wrong challenge
        // cost something, so without one there is no challenge.
        assert_noop!(
            FlPow::challenge_audit_verdict(RuntimeOrigin::signed(777), 0, WORKER, 1, 0),
            crate::Error::<Test>::NotBondedVerifier
        );

        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(verifiers[0]),
            0,
            WORKER,
            1,
            0
        ));
        // One adjudication at a time.
        assert_noop!(
            FlPow::challenge_audit_verdict(RuntimeOrigin::signed(verifiers[1]), 0, WORKER, 1, 0),
            crate::Error::<Test>::ChallengeAlreadyOpen
        );
    });
}

#[test]
fn a_verdict_cannot_be_challenged_after_its_window_closes() {
    // The window bounds how long the committee stays on the hook, and how
    // long the settled votes have to be retained to hold it there.
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 46;
        let verifiers = bond_verifiers(12);
        settle_verdict(WORKER, true, &[(verifiers[6], true)]);
        System::set_block_number(System::block_number() + 100);
        assert_noop!(
            FlPow::challenge_audit_verdict(RuntimeOrigin::signed(verifiers[0]), 0, WORKER, 1, 0),
            crate::Error::<Test>::ChallengeWindowClosed
        );
    });
}

#[test]
fn audit_execution_policy_is_registered_assigned_and_locked() {
    new_test_ext().execute_with(|| {
        let policy = crate::AuditExecutionPolicyData {
            epsilon_quantized: 8_000_000,
            epsilon_scale: 6,
            min_reexecuted_steps: 3,
            model_runtime_fingerprint: [1u8; 32],
            calibration_manifest_hash: [2u8; 32],
        };
        assert_ok!(FlPow::set_audit_execution_policy(
            RuntimeOrigin::root(),
            policy
        ));
        assert_eq!(FlPow::audit_policy_count(), 2);
        assert_eq!(FlPow::audit_policy(1), Some(policy));

        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(1),
            CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
                verification_profile: VerificationProfile::V1Norm,
                sketch_config: None,
                expected_round_cost: 0,
                privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
            },
            10_000,
        ));
        // Non-creators cannot assign a policy while the task is Pending.
        assert_noop!(
            FlPow::assign_task_audit_policy(RuntimeOrigin::signed(2), 0, 1),
            crate::Error::<Test>::NotTaskOwner
        );
        assert_ok!(FlPow::assign_task_audit_policy(
            RuntimeOrigin::signed(1),
            0,
            1
        ));
        assert_eq!(FlPow::task_audit_policy(0), Some(1));
        // The policy cannot be swapped after the task starts running.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_noop!(
            FlPow::assign_task_audit_policy(RuntimeOrigin::signed(1), 0, 1),
            crate::Error::<Test>::TaskAuditPolicyLocked
        );
    });
}

#[test]
fn degenerate_audit_execution_policy_is_rejected() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            FlPow::set_audit_execution_policy(RuntimeOrigin::root(), Default::default()),
            crate::Error::<Test>::InvalidAuditPolicy
        );
        assert_noop!(
            FlPow::set_audit_execution_policy(
                RuntimeOrigin::root(),
                crate::AuditExecutionPolicyData {
                    epsilon_quantized: 1,
                    epsilon_scale: 0,
                    min_reexecuted_steps: 4,
                    model_runtime_fingerprint: [1u8; 32],
                    calibration_manifest_hash: [2u8; 32],
                }
            ),
            crate::Error::<Test>::InvalidAuditPolicy
        );
    });
}

// === ADR 0050: hardware-class-scoped committees and assignment ============

const OTHER_FINGERPRINT: [u8; 32] = [9u8; 32];

fn declare_other_verifier_fingerprint(who: u64) {
    assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
        RuntimeOrigin::signed(who),
        BoundedVec::try_from(vec![OTHER_FINGERPRINT]).expect("fingerprint bound"),
    ));
}

#[test]
fn adr0050_audit_committee_only_draws_matching_verifiers() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        // Three verifiers on another platform do not make a pool for this
        // audit: the bootstrap fallback still applies and the latch stays open.
        for who in [70u64, 71, 72] {
            assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(who)));
            declare_other_verifier_fingerprint(who);
        }
        // An undeclared bonded verifier is not eligible either (strict).
        assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(73)));
        let key = crate::audit_key(0, &1u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x31; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &1u64, 1, 0));
        assert_eq!(
            FlPow::audit_committee_members(key)
                .expect("bootstrap snapshot")
                .into_inner(),
            vec![90, 91, 92]
        );
        assert!(!FlPow::delegate_fallback_closed());

        // Three matching verifiers close the latch and are the whole committee.
        let matching = bond_verifiers(3);
        let key2 = crate::audit_key(0, &2u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key2, ([0x32; 32], 50));
        assert!(FlPow::draw_audit_committee(0, &2u64, 1, 0));
        assert!(FlPow::delegate_fallback_closed());
        let mut members = FlPow::audit_committee_members(key2)
            .expect("committee")
            .into_inner();
        members.sort();
        assert_eq!(members, matching);
    });
}

#[test]
fn adr0050_challenge_committee_only_draws_matching_verifiers() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 47;
        let verifiers = bond_verifiers(6);
        let base = settle_verdict(WORKER, true, &[(verifiers[0], true)]);
        let challenge = crate::challenge_key(&base);
        let challenger = verifiers[5];
        for who in [verifiers[1], verifiers[2], verifiers[4]] {
            declare_other_verifier_fingerprint(who);
        }
        // One matching candidate cannot make a committee larger than the
        // original one, so the challenge is refused rather than opened.
        assert!(!FlPow::draw_challenge_committee(
            challenge,
            0,
            &WORKER,
            1,
            0,
            &challenger,
            0
        ));

        declare_verifier_fingerprint(verifiers[4]);
        assert!(FlPow::draw_challenge_committee(
            challenge,
            0,
            &WORKER,
            1,
            0,
            &challenger,
            0
        ));
        let mut members = FlPow::audit_committee_members(challenge)
            .expect("challenge committee")
            .into_inner();
        members.sort();
        assert_eq!(members, vec![verifiers[3], verifiers[4]]);
    });
}

#[test]
fn adr0050_assignment_pins_the_policy_and_filters_workers() {
    new_test_ext().execute_with(|| {
        let create = |creator: u64| {
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(creator),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 2,
                    model_hash: [3u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64, 61]).expect("crt primes"),
                    verification_profile: VerificationProfile::V1Norm,
                    sketch_config: None,
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));
        };
        for who in [1u64, 2] {
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(who),
                80,
                5_000,
                9_900,
                4,
            ));
        }
        declare_worker_fingerprint(1);
        assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
            RuntimeOrigin::signed(2),
            BoundedVec::try_from(vec![OTHER_FINGERPRINT]).expect("fingerprint bound"),
        ));

        // Task 0 has no explicit policy: assignment resolves the genesis
        // default, pins it to the task, and uses only worker 1.
        create(1);
        assert_eq!(FlPow::task_audit_policy(0), None);
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_eq!(FlPow::task_audit_policy(0), Some(0));
        assert!(
            TaskRegistry::task_assignments(0)
                .iter()
                .all(|assignment| assignment.worker_id == 1)
        );

        // Task 1 locks a policy on the other platform: only worker 2.
        assert_ok!(FlPow::set_audit_execution_policy(
            RuntimeOrigin::root(),
            crate::AuditExecutionPolicyData {
                epsilon_quantized: 8_000_000,
                epsilon_scale: 6,
                min_reexecuted_steps: 3,
                model_runtime_fingerprint: OTHER_FINGERPRINT,
                calibration_manifest_hash: [2u8; 32],
            }
        ));
        create(1);
        assert_ok!(FlPow::assign_task_audit_policy(
            RuntimeOrigin::signed(1),
            1,
            1
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 1));
        assert!(
            TaskRegistry::task_assignments(1)
                .iter()
                .all(|assignment| assignment.worker_id == 2)
        );
        assert_eq!(TaskRegistry::task_assignments(1).len(), 2);
    });
}

pub struct TestVerifierUnbondGuard;
impl flchain_task_registry::VerifierUnbondGuard<u64> for TestVerifierUnbondGuard {
    fn has_outstanding_liability(who: &u64) -> bool {
        FlPow::has_open_verifier_liability(who)
    }
}

#[test]
fn security_underbonded_worker_cannot_submit_new_work() {
    new_test_ext().execute_with(|| {
        let pair = test_vrf_keypair();
        setup_worker1_v1_task(&pair);
        TaskRegistry::slash_worker_bond(&1, 5_000);
        let commitment = worker1_shard0_commitment(&pair);
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(1), commitment),
            crate::Error::<Test>::WorkerBondInsufficient,
        );
    });
}

#[test]
fn security_verifier_exit_waits_for_all_audits_after_delay() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        let verifiers = bond_verifiers(3);
        for worker in [8u64, 9u64] {
            assert!(FlPow::schedule_audit(0, &worker, 1, 0, 0, 1));
            let key = crate::audit_key(0, &worker, 1, 0);
            crate::AuditBeacons::<Test>::insert(key, ([0x32; 32], 50));
            assert!(FlPow::draw_audit_committee(0, &worker, 1, 0));
            assert_ok!(FlPow::commit_audit_reveal(
                RuntimeOrigin::signed(worker),
                0,
                worker,
                1,
                0,
                [0x81; 32],
            ));
        }
        let verifier = verifiers[0];
        assert_eq!(crate::OpenVerifierLiabilities::<Test>::get(verifier), 2);
        assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
            verifier
        )));
        System::set_block_number(500);
        assert_noop!(
            TaskRegistry::claim_unbonded_verifier(RuntimeOrigin::signed(verifier)),
            flchain_task_registry::Error::<Test>::VerifierLiabilityOutstanding
        );
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(1),
            0,
            8,
            1,
            0
        ));
        assert_eq!(crate::OpenVerifierLiabilities::<Test>::get(verifier), 1);
        assert_noop!(
            TaskRegistry::claim_unbonded_verifier(RuntimeOrigin::signed(verifier)),
            flchain_task_registry::Error::<Test>::VerifierLiabilityOutstanding
        );
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(1),
            0,
            9,
            1,
            0
        ));
        assert!(!FlPow::has_open_verifier_liability(&verifier));
        assert_ok!(TaskRegistry::claim_unbonded_verifier(
            RuntimeOrigin::signed(verifier)
        ));
    });
}

#[test]
fn rollout_selection_keeps_three_uniform_anchors_and_adds_a_window() {
    for byte in 0..=255u8 {
        let beacon = [byte; 32];
        let anchors = crate::audit_step_indices(&beacon, 50, 3);
        let selected = crate::audit_step_indices(&beacon, 50, 5);
        assert_eq!(selected.len(), 5);
        assert!(anchors.iter().all(|i| selected.contains(i)));
        assert!(
            selected
                .iter()
                .any(|i| selected.contains(&(i + 1)) && selected.contains(&(i + 2)))
        );
    }
    assert_eq!(
        crate::audit_step_indices(&[1; 32], 50, 5),
        vec![20, 23, 34, 35, 36]
    );
    assert_eq!(
        crate::audit_step_indices(&[0xab; 32], 500, 5),
        vec![192, 193, 194, 358, 479]
    );
}

#[test]
fn forced_anomaly_audit_is_delayed_idempotent_and_scope_bound() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        let mut commitment = worker1_shard0_commitment(&vrf_pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        // The internal entry point only accepts existing verified commitments.
        assert!(FlPow::request_anomaly_audit(0, &1, 1, 0).is_err());
        crate::VerifiedCommitments::<Test>::mutate(0, |entries| {
            entries.try_push(commitment).unwrap()
        });
        System::set_block_number(10);
        assert_ok!(FlPow::request_anomaly_audit(0, &1, 1, 0));
        let collateral = TaskRegistry::commitment_collateral(0).unwrap();
        assert_eq!(collateral_reserved(1), collateral);
        assert!(FlPow::has_unresolved_audit_work(1, &1));
        assert!(FlPow::audit_steps_for(0, &1, 1, 0).is_none());
        assert_ok!(FlPow::request_anomaly_audit(0, &1, 1, 0));
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert_eq!(FlPow::pending_selections_by_task(0), 1);
        assert_eq!(collateral_reserved(1), collateral);
        System::set_block_number(11);
        let _ = <FlPow as Hooks<u64>>::on_initialize(11);
        assert!(FlPow::audit_steps_for(0, &1, 1, 0).is_some());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        // A pinned beacon and a pending vote are not final passing evidence.
        assert_eq!(FlPow::final_audit_verdict(0, &1, 1, 0), None);
        assert_eq!(FlPow::final_audit_verdict(0, &1, 2, 0), None);
        let issuance = Balances::total_issuance();
        assert_ok!(FlPow::finalize_audit(0, 1, 1, 0, false, 0));
        assert_eq!(collateral_reserved(1), 0);
        assert_eq!(Balances::total_issuance(), issuance - collateral);
    });
}

fn collateral_reserved(who: u64) -> u128 {
    <pallet_balances::Pallet<Test> as frame_support::traits::NamedReservableCurrency<
        u64,
    >>::reserved_balance_named(&flchain_task_registry::COMMITMENT_COLLATERAL_ID, &who)
}

#[test]
fn each_commitment_earmarks_collateral_until_its_audit_fate_is_known() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        System::set_block_number(1);
        let collateral = TaskRegistry::commitment_collateral(0).expect("known task");
        // P * K >= lambda * max(C, (1 - P) * R) with the mock's C = 0, R = 1.
        assert_eq!(collateral, 9);

        let free_before = Balances::free_balance(1);
        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            worker1_shard0_commitment(&vrf_pair),
        ));
        assert_eq!(collateral_reserved(1), collateral);
        assert_eq!(Balances::free_balance(1), free_before - collateral);

        System::set_block_number(2);
        let _ = <FlPow as Hooks<u64>>::on_initialize(2);
        if FlPow::pending_audits(0).is_empty() {
            assert_eq!(
                collateral_reserved(1),
                0,
                "an unselected commitment is released"
            );
            assert_eq!(Balances::free_balance(1), free_before);
        } else {
            assert_eq!(
                collateral_reserved(1),
                collateral,
                "a selected commitment stays locked"
            );
        }
    });
}

#[test]
fn a_commitment_the_worker_cannot_collateralize_is_rejected() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        System::set_block_number(1);
        let collateral = TaskRegistry::commitment_collateral(0).expect("known task");
        let _ = Balances::force_set_balance(RuntimeOrigin::root(), 1, collateral - 1);
        assert_noop!(
            FlPow::submit_commitment(
                RuntimeOrigin::signed(1),
                worker1_shard0_commitment(&vrf_pair)
            ),
            crate::Error::<Test>::InsufficientCommitmentCollateral,
        );
    });
}

#[test]
fn one_commitments_penalty_never_touches_anothers_collateral() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        let collateral = TaskRegistry::commitment_collateral(0).expect("known task");
        assert_ok!(FlPow::lock_commitment_collateral(0, &1, 1, 0));
        assert_ok!(FlPow::lock_commitment_collateral(0, &1, 1, 1));
        let issuance = Balances::total_issuance();
        let free = Balances::free_balance(1);

        FlPow::settle_commitment_collateral(crate::audit_key(0, &1u64, 1, 0), true);
        assert_eq!(
            collateral_reserved(1),
            collateral,
            "the other commitment stays fully backed"
        );
        assert_eq!(
            Balances::total_issuance(),
            issuance - collateral,
            "forfeit burns"
        );

        FlPow::settle_commitment_collateral(crate::audit_key(0, &1u64, 1, 0), true);
        assert_eq!(
            collateral_reserved(1),
            collateral,
            "settling twice is a no-op"
        );

        FlPow::settle_commitment_collateral(crate::audit_key(0, &1u64, 1, 1), false);
        assert_eq!(collateral_reserved(1), 0);
        assert_eq!(Balances::free_balance(1), free + collateral);
        assert!(
            crate::CommitmentCollaterals::<Test>::iter()
                .next()
                .is_none()
        );
    });
}

#[test]
fn audit_outcomes_release_or_forfeit_collateral() {
    new_test_ext().execute_with(|| {
        let vrf_pair = test_vrf_keypair();
        setup_worker1_v1_task(&vrf_pair);
        bond_verifiers(3);
        System::set_block_number(1);
        let collateral = TaskRegistry::commitment_collateral(0).expect("known task");
        for shard in 0..4u16 {
            assert_ok!(FlPow::lock_commitment_collateral(0, &1, 1, shard));
            assert!(FlPow::schedule_audit(0, &1, 1, shard, 0, 1));
            crate::AuditBeacons::<Test>::insert(
                crate::audit_key(0, &1u64, 1, shard),
                ([0x55; 32], 50),
            );
            assert!(FlPow::draw_audit_committee(0, &1, 1, shard));
        }
        // Shard 0: digest present, no quorum (not attributable) -> released.
        assert_ok!(FlPow::commit_audit_reveal(
            RuntimeOrigin::signed(1),
            0,
            1,
            1,
            0,
            [0x47; 32]
        ));
        // Shard 1: no digest (attributable silence) -> forfeited.
        System::set_block_number(21);
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(999),
            0,
            1,
            1,
            0
        ));
        assert_eq!(collateral_reserved(1), 3 * collateral);
        let issuance = Balances::total_issuance();
        assert_ok!(FlPow::close_audit_vote(
            RuntimeOrigin::signed(999),
            0,
            1,
            1,
            1
        ));
        assert_eq!(collateral_reserved(1), 2 * collateral);
        assert!(
            Balances::total_issuance() <= issuance - collateral,
            "silence forfeits"
        );
        let issuance = Balances::total_issuance();
        // Shard 2: final FAIL -> forfeited. Shard 3: final PASS -> released.
        assert_ok!(FlPow::finalize_audit(0, 1, 1, 2, false, 0));
        assert_eq!(Balances::total_issuance(), issuance - collateral);
        assert_ok!(FlPow::finalize_audit(0, 1, 1, 3, true, 10_000));
        assert_eq!(collateral_reserved(1), 0);
        assert!(
            crate::CommitmentCollaterals::<Test>::iter()
                .next()
                .is_none()
        );
    });
}

#[test]
fn unavailable_committee_timeout_releases_collateral_without_worker_fault() {
    new_test_ext().execute_with(|| {
        setup_worker1_v1_task(&test_vrf_keypair());
        System::set_block_number(1);
        crate::DelegateFallbackClosed::<Test>::put(true);
        let free = Balances::free_balance(1);
        let bond = Balances::reserved_balance(1);
        assert_ok!(FlPow::lock_commitment_collateral(0, &1, 1, 0));
        assert!(collateral_reserved(1) > 0);
        assert!(FlPow::schedule_audit(0, &1, 1, 0, 0, 1));
        let key = crate::audit_key(0, &1u64, 1, 0);
        crate::AuditBeacons::<Test>::insert(key, ([0x33; 32], 50));
        // Mock horizon: request 1 + entropy 1 + vote 20 + challenge 50.
        System::set_block_number(71);
        assert_ok!(FlPow::retry_audit_committee(
            RuntimeOrigin::signed(99),
            0,
            1,
            1,
            0
        ));
        assert_eq!(FlPow::pending_audits(0).len(), 1);
        assert!(collateral_reserved(1) > 0);
        System::set_block_number(72);
        assert_ok!(FlPow::retry_audit_committee(
            RuntimeOrigin::signed(99),
            0,
            1,
            1,
            0
        ));
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::unresolved_audits_by_epoch_worker(1, 1), 0);
        assert_eq!(collateral_reserved(1), 0);
        assert_eq!(Balances::free_balance(1), free);
        assert_eq!(Balances::reserved_balance(1), bond);
        assert_eq!(FlPow::missed_audit_reveals(1), 0);
        assert!(crate::InconclusiveAuditKeys::<Test>::contains_key(key));
        assert!(FlPow::audit_results(0).is_empty());
        assert_ok!(FlPow::request_anomaly_audit(0, &1, 1, 0));
        assert!(FlPow::pending_audits(0).is_empty());
        assert_noop!(
            FlPow::retry_audit_committee(RuntimeOrigin::signed(99), 0, 1, 1, 0),
            crate::Error::<Test>::AuditNotFound
        );
    });
}

#[test]
fn unavailable_committee_timeout_does_not_require_policy_or_beacon() {
    for (beacon, policy) in [(false, true), (true, false), (false, false)] {
        new_test_ext().execute_with(|| {
            setup_worker1_v1_task(&test_vrf_keypair());
            System::set_block_number(1);
            let free = Balances::free_balance(1);
            let bond = Balances::reserved_balance(1);
            assert_ok!(FlPow::lock_commitment_collateral(0, &1, 1, 0));
            assert!(FlPow::schedule_audit(0, &1, 1, 0, 0, 1));
            let key = crate::audit_key(0, &1u64, 1, 0);
            if beacon {
                crate::AuditBeacons::<Test>::insert(key, ([0x33; 32], 50));
            }
            if !policy {
                crate::AuditPolicySnapshots::<Test>::remove(key);
            }
            System::set_block_number(71);
            let expected = if beacon {
                crate::Error::<Test>::AuditPolicyNotFound
            } else {
                crate::Error::<Test>::AuditNotFound
            };
            assert_noop!(
                FlPow::retry_audit_committee(RuntimeOrigin::signed(99), 0, 1, 1, 0),
                expected
            );
            assert!(collateral_reserved(1) > 0);
            System::set_block_number(72);
            assert_ok!(FlPow::retry_audit_committee(
                RuntimeOrigin::signed(99),
                0,
                1,
                1,
                0
            ));
            assert!(FlPow::pending_audits(0).is_empty());
            assert_eq!(collateral_reserved(1), 0);
            assert_eq!(Balances::free_balance(1), free);
            assert_eq!(Balances::reserved_balance(1), bond);
            assert_eq!(FlPow::missed_audit_reveals(1), 0);
            assert!(crate::InconclusiveAuditKeys::<Test>::contains_key(key));
            assert!(FlPow::audit_results(0).is_empty());
        });
    }
}

#[test]
fn anomaly_collateral_is_atomic_on_insufficient_balance_and_queue_overflow() {
    new_test_ext().execute_with(|| {
        let pair = test_vrf_keypair();
        setup_worker1_v1_task(&pair);
        let mut commitment = worker1_shard0_commitment(&pair);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        crate::VerifiedCommitments::<Test>::mutate(0, |entries| {
            entries.try_push(commitment).unwrap()
        });
        System::set_block_number(10);
        let collateral = TaskRegistry::commitment_collateral(0).unwrap();
        assert_ok!(Balances::force_set_balance(
            RuntimeOrigin::root(),
            1,
            collateral - 1
        ));
        assert_noop!(
            FlPow::request_anomaly_audit(0, &1, 1, 0),
            crate::Error::<Test>::InsufficientCommitmentCollateral
        );
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert_eq!(collateral_reserved(1), 0);
        assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), 1, 1_000));
        let selection = crate::AuditSelectionOf::<Test> {
            worker: 2,
            task_id: 0,
            epoch: 1,
            shard_index: 0,
            vrf_pre_output: [0; 32],
            submitted_at: 10,
            num_leaves: 50,
        };
        // Spec 55: back-pressure replaces the per-block cap. A queue whose
        // oldest unresolved entry is > MaxAuditSelectionLagBlocks (50 in the
        // mock) overdue refuses new selections without side effects.
        crate::AuditSelectionQueue::<Test>::insert(1u64, 0u32, selection.clone());
        crate::AuditSelectionQueueLen::<Test>::insert(1u64, 1u32);
        crate::AuditSelectionCursor::<Test>::put((1u64, 0u32));
        System::set_block_number(52);
        assert_noop!(
            FlPow::request_anomaly_audit(0, &1, 1, 0),
            crate::Error::<Test>::AuditQueueCongested
        );
        assert_eq!(collateral_reserved(1), 0);
        assert_eq!(Balances::free_balance(1), 1_000);
        assert!(FlPow::pending_audits(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        crate::AuditSelectionQueue::<Test>::remove(1u64, 0u32);
        crate::AuditSelectionQueueLen::<Test>::remove(1u64);
        crate::AuditSelectionCursor::<Test>::kill();
        System::set_block_number(10);
        assert_ok!(FlPow::request_anomaly_audit(0, &1, 1, 0));
        assert_eq!(collateral_reserved(1), collateral);
        assert_ok!(FlPow::finalize_audit(0, 1, 1, 0, true, 10_000));
        assert_eq!(collateral_reserved(1), 0);
        assert_eq!(Balances::free_balance(1), 1_000);
    });
}

// === Spec 55: append-only audit-selection queue =========================

fn queue_selection_entry(i: u64, submitted_at: u64) -> AuditSelectionData<u64> {
    let mut pre = [0u8; 32];
    pre[..8].copy_from_slice(&i.to_le_bytes());
    AuditSelectionData {
        worker: 10_000 + i,
        task_id: i % 8,
        epoch: 1,
        shard_index: 0,
        vrf_pre_output: pre,
        submitted_at,
        num_leaves: 50,
    }
}

fn set_entropy_hashes(height: u64, salt: u8) {
    for back in 1..=3u64 {
        frame_system::BlockHash::<Test>::insert(
            height - back,
            sp_core::H256::from([salt.wrapping_add(back as u8); 32]),
        );
    }
}

fn scheduled_workers() -> Vec<u64> {
    let mut workers: Vec<u64> = (0..8u64)
        .flat_map(|task| {
            FlPow::pending_audits(task)
                .into_iter()
                .map(|entry| entry.worker)
        })
        .collect();
    workers.sort();
    workers
}

const QUEUED: u64 = 200;

#[test]
fn audit_queue_has_no_per_block_cap() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        // 200 > the old network-wide cap of 64 selections per block.
        for i in 0..QUEUED {
            assert_ok!(FlPow::queue_audit_selection(
                10,
                queue_selection_entry(i, 1)
            ));
        }
        assert_eq!(FlPow::queued_audit_selections(10).len() as u64, QUEUED);
        System::set_block_number(10);
        set_entropy_hashes(10, 1);
        let _ = <FlPow as Hooks<u64>>::on_initialize(10);
        assert!(FlPow::queued_audit_selections(10).is_empty());
        assert!(!crate::AuditSelectionQueueLen::<Test>::contains_key(10));
        assert!(!crate::AuditSelectionEntropy::<Test>::contains_key(10));
        assert_eq!(crate::AuditSelectionCursor::<Test>::get(), Some((11, 0)));
        for i in 0..QUEUED {
            assert_eq!(FlPow::pending_selections_by_epoch_worker(1, 10_000 + i), 0);
        }
        let selected = scheduled_workers().len() as u64;
        assert!(
            selected > 0 && selected < QUEUED,
            "a 25% draw selects some, not all"
        );
    });
}

fn run_with_drain_budget(starve: bool) -> Vec<u64> {
    let mut ext = new_test_ext();
    ext.execute_with(|| {
        System::set_block_number(1);
        for i in 0..QUEUED {
            assert_ok!(FlPow::queue_audit_selection(
                10,
                queue_selection_entry(i, 1)
            ));
        }
        System::set_block_number(10);
        set_entropy_hashes(10, 1);
        if !starve {
            let _ = <FlPow as Hooks<u64>>::on_initialize(10);
            return scheduled_workers();
        }
        // The resolve height pins its entropy, then gets almost no budget.
        let _ = FlPow::pin_audit_selection_entropy(10);
        let tiny = <() as crate::WeightInfo>::audit_queue_base()
            .saturating_add(<() as crate::WeightInfo>::audit_queue_step().saturating_mul(3))
            .saturating_add(<() as crate::WeightInfo>::resolve_audit_selection(true))
            .saturating_add(<() as crate::WeightInfo>::bootstrap_committee());
        let used = FlPow::drain_audit_selections(10, tiny);
        assert!(used.all_lte(tiny), "the drain never exceeds its budget");
        let left = FlPow::queued_audit_selections(10).len() as u64;
        assert!(
            left > 0 && left < QUEUED,
            "a tiny budget resolves some entries, not all"
        );
        // Later blocks carry completely different hashes: an author who
        // delayed resolution must not get a re-roll.
        System::set_block_number(13);
        set_entropy_hashes(13, 200);
        let _ = <FlPow as Hooks<u64>>::on_idle(13, frame_support::weights::Weight::MAX);
        assert!(FlPow::queued_audit_selections(10).is_empty());
        scheduled_workers()
    })
}

#[test]
fn deferred_audit_resolution_cannot_reroll_the_draw() {
    let prompt = run_with_drain_budget(false);
    let deferred = run_with_drain_budget(true);
    assert!(!prompt.is_empty());
    assert_eq!(
        prompt, deferred,
        "pinned entropy makes the draw independent of timing"
    );
}

#[test]
fn audit_queue_drains_in_submission_order_across_heights() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        for i in 0..5u64 {
            assert_ok!(FlPow::queue_audit_selection(3, queue_selection_entry(i, 1)));
            assert_ok!(FlPow::queue_audit_selection(
                4,
                queue_selection_entry(100 + i, 1)
            ));
        }
        System::set_block_number(3);
        set_entropy_hashes(3, 7);
        let _ = FlPow::pin_audit_selection_entropy(3);
        // A budget that always fits at least one entry of either path, but not
        // all ten: every partial drain must remove a prefix and leave a suffix.
        let small = <() as crate::WeightInfo>::audit_queue_base()
            .saturating_add(<() as crate::WeightInfo>::audit_queue_step().saturating_mul(2))
            .saturating_add(<() as crate::WeightInfo>::resolve_audit_selection(true))
            .saturating_add(<() as crate::WeightInfo>::bootstrap_committee());
        let order: Vec<u64> = (0..5u64).map(|i| 10_000 + i).collect();
        let mut rounds = 0;
        while !FlPow::queued_audit_selections(3).is_empty() {
            let used = FlPow::drain_audit_selections(3, small);
            assert!(used.all_lte(small));
            let left: Vec<u64> = FlPow::queued_audit_selections(3)
                .into_iter()
                .map(|s| s.worker)
                .collect();
            let done = order.len() - left.len();
            assert!(done > 0 || rounds > 0, "each drain makes progress");
            assert_eq!(left, order[done..].to_vec(), "drained entries are a prefix");
            if !left.is_empty() {
                assert_eq!(
                    crate::AuditSelectionCursor::<Test>::get(),
                    Some((3, done as u32))
                );
            }
            rounds += 1;
            assert!(rounds <= 5);
        }
        // Height 4 is not due yet, whatever the budget.
        let _ = FlPow::drain_audit_selections(3, frame_support::weights::Weight::MAX);
        assert!(FlPow::queued_audit_selections(3).is_empty());
        assert_eq!(FlPow::queued_audit_selections(4).len(), 5);
        assert_eq!(crate::AuditSelectionCursor::<Test>::get(), Some((4, 0)));
    });
}

#[test]
fn legacy_selection_buckets_migrate_in_order() {
    use frame_support::traits::{GetStorageVersion, StorageVersion};
    new_test_ext().execute_with(|| {
        StorageVersion::new(0).put::<FlPow>();
        System::set_block_number(20);
        let bucket = |offset: u64| {
            BoundedVec::<_, ConstU32<80>>::try_from(
                (0..3u64)
                    .map(|i| queue_selection_entry(offset + i, 19))
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        crate::PendingAuditSelections::<Test>::insert(22, bucket(10));
        crate::PendingAuditSelections::<Test>::insert(21, bucket(0));
        let _ = crate::migrations::v1::migrate::<Test>();
        assert_eq!(FlPow::on_chain_storage_version(), StorageVersion::new(1));
        assert_eq!(crate::PendingAuditSelections::<Test>::iter().count(), 0);
        let workers = |h| {
            FlPow::queued_audit_selections(h)
                .into_iter()
                .map(|s| s.worker)
                .collect::<Vec<_>>()
        };
        assert_eq!(workers(21), vec![10_000, 10_001, 10_002]);
        assert_eq!(workers(22), vec![10_010, 10_011, 10_012]);
        assert_eq!(crate::AuditSelectionCursor::<Test>::get(), Some((20, 0)));
        // Idempotent.
        let _ = crate::migrations::v1::migrate::<Test>();
        assert_eq!(workers(21).len(), 3);
    });
}

/// Spec 56 (ADR 0093): the pre-index committee draw, written out against the
/// `VerifierList` scan. The live draw must pick exactly these members.
fn reference_draw(
    candidates: Vec<u64>,
    domain: &[u8],
    key: [u8; 32],
    entropy: [u8; 32],
    attempt: Option<u32>,
    target: usize,
) -> Vec<u64> {
    let mut candidates = candidates;
    let mut members = Vec::new();
    let mut cursor = 0u32;
    while members.len() < target && !candidates.is_empty() {
        let draw = match attempt {
            Some(attempt) => (domain, key, entropy, attempt, cursor).encode(),
            None => (domain, key, entropy, cursor).encode(),
        };
        // The live draw hashes the SCALE encoding of the encoded tuple.
        let draw = draw.using_encoded(sp_io::hashing::blake2_256);
        let pick =
            (u32::from_be_bytes([draw[0], draw[1], draw[2], draw[3]]) as usize) % candidates.len();
        members.push(candidates.remove(pick));
        cursor += 1;
    }
    members
}

/// Spec 56 (ADR 0093): a pool where verifiers joined, declared, were slashed,
/// unbonded and re-bonded in mixed order. The fingerprint index must equal
/// the scan for both fingerprints.
fn churned_verifier_pool() -> Vec<u64> {
    let verifiers = bond_verifiers(26);
    // Some declare only the other platform, some both, and one joins the
    // matching set late from the middle of the list.
    for who in [verifiers[2], verifiers[9], verifiers[17]] {
        declare_other_verifier_fingerprint(who);
    }
    for who in [verifiers[4], verifiers[11]] {
        assert_ok!(TaskRegistry::set_verifier_runtime_fingerprints(
            RuntimeOrigin::signed(who),
            BoundedVec::try_from(vec![OTHER_FINGERPRINT, [1u8; 32]]).expect("fingerprint bound"),
        ));
    }
    declare_verifier_fingerprint(verifiers[9]);
    // Slashed below the minimum bond, then one of them tops up again.
    TaskRegistry::slash_verifier_bond(&verifiers[5], 1_000);
    TaskRegistry::slash_verifier_bond(&verifiers[13], 1_000);
    assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(
        verifiers[13]
    )));
    // Unbonding leaves the pool; one re-bonds and re-declares at the end.
    assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
        verifiers[7]
    )));
    assert_ok!(TaskRegistry::unbond_verifier(RuntimeOrigin::signed(
        verifiers[20]
    )));
    assert_ok!(TaskRegistry::bond_verifier(RuntimeOrigin::signed(
        verifiers[7]
    )));
    declare_verifier_fingerprint(verifiers[7]);
    for key in [[1u8; 32], OTHER_FINGERPRINT] {
        assert_eq!(
            TaskRegistry::eligible_verifiers(&key),
            TaskRegistry::scan_eligible_verifiers(&key)
        );
    }
    verifiers
}

/// Spec 56 (ADR 0093): base committees drawn from the fingerprint index are
/// the committees the old `VerifierList` scan drew, for many beacons.
#[test]
fn base_committee_from_the_index_matches_the_old_scan() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        churned_verifier_pool();
        for (epoch, worker) in (1u32..=12).zip(40u64..) {
            let key = crate::audit_key(0, &worker, epoch, 0);
            let entropy = [epoch as u8 ^ 0x5A; 32];
            assert!(FlPow::schedule_audit(0, &worker, epoch, 0, 0, 1));
            crate::AuditBeacons::<Test>::insert(key, (entropy, 50));
            let expected = reference_draw(
                TaskRegistry::scan_eligible_verifiers(&[1u8; 32])
                    .into_iter()
                    .filter(|account| *account != worker)
                    .collect(),
                b"FLCHAIN-AUDIT-COMMITTEE-V1",
                key,
                entropy,
                None,
                7,
            );
            assert!(FlPow::draw_audit_committee(0, &worker, epoch, 0));
            assert_eq!(
                FlPow::audit_committee_members(key)
                    .expect("committee")
                    .into_inner(),
                expected
            );
        }
    });
}

/// Spec 56 (ADR 0093): the challenge committee drawn from the index is the
/// one the old scan drew, with the worker, the challenger and the whole base
/// committee excluded.
#[test]
fn challenge_committee_from_the_index_matches_the_old_scan() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        const WORKER: u64 = 41;
        let verifiers = churned_verifier_pool();
        let base = [verifiers[10], verifiers[12], verifiers[14]];
        let key = settle_verdict(
            WORKER,
            true,
            &[(base[0], true), (base[1], true), (base[2], true)],
        );
        let challenge = crate::challenge_key(&key);
        let challenger = verifiers[0];
        let (entropy, _) = crate::AuditBeacons::<Test>::get(key).expect("beacon");
        let expected = reference_draw(
            TaskRegistry::scan_eligible_verifiers(&[1u8; 32])
                .into_iter()
                .filter(|account| {
                    *account != WORKER && *account != challenger && !base.contains(account)
                })
                .collect(),
            b"FLCHAIN-AUDIT-CHALLENGE-COMMITTEE-V1",
            challenge,
            entropy,
            Some(1),
            base.len() * 2,
        );
        assert_ok!(FlPow::challenge_audit_verdict(
            RuntimeOrigin::signed(challenger),
            0,
            WORKER,
            1,
            0
        ));
        assert_eq!(
            FlPow::audit_committee_members(challenge)
                .expect("challenge committee")
                .into_inner(),
            expected
        );
    });
}

// ---------------------------------------------------------------------------
// Spec 57 (ADR 0094): worker-signed commitment batches.
// ---------------------------------------------------------------------------

/// Register `workers`, create a 4-shard V1 task and assign it. Returns the
/// `(worker, shard)` assignments.
fn setup_batch_task(workers: &[u64]) -> Vec<(u64, u16)> {
    setup_batch_cohort(workers, 2)
}

fn setup_batch_cohort(workers: &[u64], per_shard: u32) -> Vec<(u64, u16)> {
    setup_batch_grid(workers, per_shard, vec![59, 61, 67, 71])
}

fn setup_batch_grid(workers: &[u64], per_shard: u32, primes: Vec<u64>) -> Vec<(u64, u16)> {
    TEST_MIN_WORKERS_PER_SHARD.with(|value| value.set(per_shard));
    for &who in workers {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(who),
            80,
            5_000,
            9_900,
            4,
        ));
        declare_worker_fingerprint(who);
    }
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(workers[0]),
        CreateTaskParams {
            task_profile: Default::default(),
            epoch: 1,
            model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
            parameter_count: 7_000_000_000,
            num_shards: primes.len() as u16,
            model_hash: [3u8; 32],
            min_train_steps: 50,
            crt_primes: BoundedVec::try_from(primes).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
            expected_round_cost: 0,
            privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
        },
        10_000,
    ));

    assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
    for &who in workers {
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            who,
            12_300,
            100
        ));
    }
    TaskRegistry::assignments_for(0)
        .iter()
        .map(|assignment| (assignment.worker_id, assignment.shard_index))
        .collect()
}

fn genesis_hash() -> Vec<u8> {
    frame_system::Pallet::<Test>::block_hash(0u64)
        .as_ref()
        .to_vec()
}

/// An unsigned batch commitment: no VRF output and no submission height.
fn batch_commitment(worker: u64, shard_index: u16) -> GradientCommitmentData<u64> {
    let task = TaskRegistry::tasks(0).expect("task stored");
    let mut commitment =
        encode_bounded_commitment(&task, worker, shard_index, 60, VrfOutputData::default(), 0);
    commitment.dp_policy = Some(crate::DpPolicyData {
        sample_rate_milli: 1_000,
        clip_norm_quantized: 1_000_000,
        accountant_id: crate::DP_ACCOUNTANT_ID_RDP,
    });
    commitment
}

fn sign_leaf(signer: u64, commitment: GradientCommitmentData<u64>) -> crate::SignedLeafOf<Test> {
    let message = crate::batch_leaf_message(14, &genesis_hash(), &commitment);
    crate::SignedLeafData {
        commitment,
        signature: sp_runtime::testing::TestSignature(signer, message.to_vec()),
    }
}

fn batch(
    leaves: Vec<crate::SignedLeafOf<Test>>,
) -> BoundedVec<crate::SignedLeafOf<Test>, ConstU32<32>> {
    BoundedVec::try_from(leaves).expect("batch bound")
}

#[test]
fn a_signed_batch_lands_every_leaf_like_a_single_submission() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        assert!(assignments.len() >= 2);
        let leader = assignments[0].0;
        let leaves: Vec<_> = assignments
            .iter()
            .map(|&(who, shard)| sign_leaf(who, batch_commitment(who, shard)))
            .collect();
        let messages: Vec<[u8; 32]> = leaves
            .iter()
            .map(|leaf| crate::batch_leaf_message(14, &genesis_hash(), &leaf.commitment))
            .collect();
        assert_ok!(FlPow::submit_commitment_batch(
            RuntimeOrigin::signed(leader),
            0,
            1,
            batch(leaves),
        ));

        let stored = FlPow::verified_commitments(0);
        assert_eq!(stored.len(), assignments.len());
        assert!(stored.iter().all(|c| c.submitted_at == 3));
        let queued = FlPow::queued_audit_selections(4);
        assert_eq!(queued.len(), assignments.len());
        for (index, &(who, shard)) in assignments.iter().enumerate() {
            assert!(crate::SubmittedCommitments::<Test>::get((
                &who, 0, 1, shard
            )));
            assert!(
                crate::CommitmentCollaterals::<Test>::contains_key(crate::audit_key(
                    0, &who, 1, shard
                )),
                "every leaf escrows its own audit collateral"
            );
            assert_eq!(queued[index].worker, who);
            assert_eq!(
                queued[index].vrf_pre_output, messages[index],
                "the delayed draw is keyed by the signed leaf digest"
            );
        }
        assert_eq!(
            FlPow::pending_selections_by_task(0),
            assignments.len() as u32
        );
        assert_eq!(EpochSubmissionRange::<Test>::get(0, 1), Some((3, 3)));
        let verified_events = System::events()
            .iter()
            .filter(|record| {
                matches!(
                    record.event,
                    RuntimeEvent::FlPow(crate::Event::CommitmentVerified { .. })
                )
            })
            .count();
        assert_eq!(verified_events, assignments.len());
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::FlPow(crate::Event::CommitmentBatchSubmitted {
                task_id: 0,
                epoch: 1,
                leaves,
                ..
            }) if leaves == assignments.len() as u32
        )));
    });
}

#[test]
fn a_batch_leaf_must_carry_its_own_workers_signature_over_the_exact_commitment() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (leader, _) = assignments[0];
        let &(victim, shard) = assignments
            .iter()
            .find(|&&(who, _)| who != leader)
            .expect("a second worker");

        // Signed by the leader instead of the leaf's worker.
        let forged = sign_leaf(leader, batch_commitment(victim, shard));
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![forged])
            ),
            crate::Error::<Test>::InvalidLeafSignature,
        );

        // Signed correctly, then altered by whoever relays it.
        let mut tampered = sign_leaf(victim, batch_commitment(victim, shard));
        tampered.commitment.num_samples += 1;
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![tampered])
            ),
            crate::Error::<Test>::InvalidLeafSignature,
        );

        let commitment = batch_commitment(victim, shard);
        let obsolete = crate::batch_leaf_message(13, &genesis_hash(), &commitment);
        let stale = crate::SignedLeafData {
            commitment,
            signature: sp_runtime::testing::TestSignature(victim, obsolete.to_vec()),
        };
        assert_noop!(
            FlPow::submit_commitment_batch(RuntimeOrigin::signed(leader), 0, 1, batch(vec![stale])),
            crate::Error::<Test>::InvalidLeafSignature,
        );

        // A signature made for another chain (other genesis hash).
        let commitment = batch_commitment(victim, shard);
        let foreign = crate::batch_leaf_message(14, &[0xee; 32], &commitment);
        let replayed = crate::SignedLeafData {
            commitment,
            signature: sp_runtime::testing::TestSignature(victim, foreign.to_vec()),
        };
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![replayed])
            ),
            crate::Error::<Test>::InvalidLeafSignature,
        );
    });
}

#[test]
fn a_batch_is_all_or_nothing_and_dedups_within_and_across_paths() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (leader, _) = assignments[0];
        let (who, shard) = assignments[1];
        let leaf = sign_leaf(who, batch_commitment(who, shard));

        // The same leaf twice in one batch: the second sees the first's flag,
        // and the whole batch rolls back.
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![leaf.clone(), leaf.clone()])
            ),
            crate::Error::<Test>::DuplicateCommitment,
        );

        assert_ok!(FlPow::submit_commitment_batch(
            RuntimeOrigin::signed(leader),
            0,
            1,
            batch(vec![leaf.clone()])
        ));
        // Replaying the accepted leaf in a later batch is a duplicate.
        assert_noop!(
            FlPow::submit_commitment_batch(RuntimeOrigin::signed(leader), 0, 1, batch(vec![leaf])),
            crate::Error::<Test>::DuplicateCommitment,
        );
        // So is the same (worker, task, epoch, shard) on the single path.
        let mut single = batch_commitment(who, shard);
        single.vrf_output = VrfOutputData {
            pre_output: [1u8; 32],
            proof: [2u8; 64],
        };
        assert_noop!(
            FlPow::submit_commitment(RuntimeOrigin::signed(who), single),
            crate::Error::<Test>::DuplicateCommitment,
        );
    });
}

#[test]
fn a_batch_rejects_malformed_leaves_and_outside_leaders() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (leader, _) = assignments[0];
        let (who, shard) = assignments[1];

        assert_noop!(
            FlPow::submit_commitment_batch(RuntimeOrigin::signed(leader), 0, 1, batch(vec![])),
            crate::Error::<Test>::EmptyCommitmentBatch,
        );

        let good = sign_leaf(who, batch_commitment(who, shard));
        // Account 50 is funded but holds no assignment on the task.
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(50),
                0,
                1,
                batch(vec![good.clone()])
            ),
            crate::Error::<Test>::BatchLeaderNotAssigned,
        );
        // The batch header must match every leaf.
        assert_noop!(
            FlPow::submit_commitment_batch(RuntimeOrigin::signed(leader), 0, 2, batch(vec![good])),
            crate::Error::<Test>::BatchLeafMismatch,
        );

        // A leaf may not bring its own VRF output or submission height.
        let mut with_vrf = batch_commitment(who, shard);
        with_vrf.vrf_output.pre_output = [9u8; 32];
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![sign_leaf(who, with_vrf)])
            ),
            crate::Error::<Test>::BatchLeafMismatch,
        );
        let mut with_height = batch_commitment(who, shard);
        with_height.submitted_at = 2;
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![sign_leaf(who, with_height)])
            ),
            crate::Error::<Test>::BatchLeafMismatch,
        );

        // A leaf of a registered worker that holds no assignment here.
        let outsider = (1u64..=4)
            .find(|w| !assignments.iter().any(|&(a, _)| a == *w))
            .expect("an unassigned worker");
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![sign_leaf(outsider, batch_commitment(outsider, 0))])
            ),
            crate::Error::<Test>::WorkerNotAssigned,
        );

        // Field verification still runs on every leaf.
        let mut short = batch_commitment(who, shard);
        short.num_steps = 10;
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![sign_leaf(who, short)])
            ),
            crate::Error::<Test>::InsufficientSteps,
        );
    });
}

#[test]
fn batched_leaves_resolve_one_by_one_through_the_audit_queue() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (leader, _) = assignments[0];
        let leaves: Vec<_> = assignments
            .iter()
            .map(|&(who, shard)| sign_leaf(who, batch_commitment(who, shard)))
            .collect();
        assert_ok!(FlPow::submit_commitment_batch(
            RuntimeOrigin::signed(leader),
            0,
            1,
            batch(leaves),
        ));
        for &(who, _) in &assignments {
            assert!(FlPow::has_unresolved_audit_work(1, &who));
        }

        System::set_block_number(4);
        let _ = <FlPow as Hooks<u64>>::on_initialize(4);
        assert!(FlPow::queued_audit_selections(4).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        let pending = FlPow::pending_audits(0);
        for &(who, shard) in &assignments {
            let audited = pending
                .iter()
                .any(|entry| entry.worker == who && entry.shard_index == shard);
            let key = crate::audit_key(0, &who, 1, shard);
            // Each leaf either drew an audit (collateral stays escrowed) or
            // was released on its own: no leaf rides on another's draw.
            assert_eq!(
                crate::CommitmentCollaterals::<Test>::contains_key(key),
                audited,
                "collateral of an unselected leaf is released at resolution"
            );
            assert_eq!(FlPow::pending_selections_by_epoch_worker(1, who), 0);
        }
    });
}

#[test]
fn a_batch_leaf_needs_a_registered_worker_record() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (leader, _) = assignments[0];
        let (who, shard) = assignments[1];
        crate::WorkerRecords::<Test>::remove(who);
        assert_noop!(
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(leader),
                0,
                1,
                batch(vec![sign_leaf(who, batch_commitment(who, shard))])
            ),
            crate::Error::<Test>::WorkerRecordMissing,
        );
    });
}

#[test]
fn batch_leaf_digest_is_bound_to_genesis_and_every_field() {
    let commitment = GradientCommitmentData {
        worker: 7u64,
        task_id: 1,
        shard_index: 2,
        epoch: 3,
        num_samples: 4,
        num_steps: 5,
        dp_sigma_quantized: 6,
        dp_noise_commitment: [7u8; 32],
        vrf_output: VrfOutputData::default(),
        submitted_at: 0,
        model_hash: [8u8; 32],
        verification_profile: VerificationProfile::V1Norm,
        update_root: [9u8; 32],
        masked_payload_hash: [10u8; 32],
        params_id: [11u8; 32],
        vector_meta: None,
        dp_policy: None,
        transcript_meta: None,
    };
    let base = crate::batch_leaf_message(14, &[1u8; 32], &commitment);
    assert_ne!(base, crate::batch_leaf_message(14, &[2u8; 32], &commitment));
    let mut changed = commitment.clone();
    changed.update_root[0] ^= 1;
    assert_ne!(base, crate::batch_leaf_message(14, &[1u8; 32], &changed));
    let mut changed = commitment;
    changed.shard_index += 1;
    assert_ne!(base, crate::batch_leaf_message(14, &[1u8; 32], &changed));
}

#[test]
fn bootstrap_draw_reserves_the_whole_snapshot_before_touching_liabilities() {
    for seats in [0u32, 7, 21] {
        new_test_ext().execute_with(|| {
            TestBootstrapSeats::set(seats);
            System::set_block_number(1);
            let entropy = [42u8; 32];
            let entry = (0..10000u64)
                .map(|i| queue_selection_entry(i, 1))
                .find(|entry| FlPow::audit_selection_draw(entry, &entropy).2)
                .unwrap();
            let key =
                crate::audit_key(entry.task_id, &entry.worker, entry.epoch, entry.shard_index);
            assert_ok!(FlPow::queue_audit_selection(3, entry));
            crate::AuditSelectionCursor::<Test>::put((3u64, 0u32));
            crate::AuditSelectionEntropy::<Test>::insert(3, entropy);
            System::set_block_number(3);
            let exact = <() as crate::WeightInfo>::audit_queue_base()
                .saturating_add(<() as crate::WeightInfo>::audit_queue_step())
                .saturating_add(<() as crate::WeightInfo>::resolve_audit_selection(true))
                .saturating_add(<() as crate::WeightInfo>::bootstrap_committee());
            let short = exact.saturating_sub(frame_support::weights::Weight::from_parts(1, 0));
            assert!(FlPow::drain_audit_selections(3, short).all_lte(short));
            assert_eq!(FlPow::queued_audit_selections(3).len(), 1);
            assert!(!FlPow::has_open_verifier_liability(&90));
            assert_eq!(FlPow::drain_audit_selections(3, exact), exact);
            assert!(FlPow::queued_audit_selections(3).is_empty());
            let members = FlPow::audit_committee_members(key).unwrap_or_default();
            assert_eq!(members.len() as u32, seats);
            for member in members.iter() {
                assert!(FlPow::has_open_verifier_liability(member));
            }
            if seats == 0 {
                assert_eq!(FlPow::audits_without_committee(), 1);
            }
        });
    }
}

#[test]
fn damaged_queue_never_skips_or_redraws() {
    new_test_ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(FlPow::queue_audit_selection(3, queue_selection_entry(0, 1)));
        crate::AuditSelectionCursor::<Test>::put((3u64, 0u32));
        System::set_block_number(4);
        let _ = FlPow::drain_audit_selections(4, frame_support::weights::Weight::MAX);
        assert_eq!(crate::AuditSelectionCursor::<Test>::get(), Some((3, 0)));
        assert!(!crate::AuditSelectionEntropy::<Test>::contains_key(3));
        assert!(crate::AuditSelectionQueue::<Test>::contains_key(3, 0));
        crate::AuditSelectionEntropy::<Test>::insert(3, [7u8; 32]);
        crate::AuditSelectionQueue::<Test>::remove(3, 0);
        let _ = FlPow::drain_audit_selections(4, frame_support::weights::Weight::MAX);
        assert_eq!(crate::AuditSelectionCursor::<Test>::get(), Some((3, 0)));
        assert_eq!(crate::AuditSelectionQueueLen::<Test>::get(3), 1);
    });
}

#[test]
fn production_v2_batch_matches_python_scale_and_sr25519_vector() {
    use codec::Decode;
    use sp_runtime::{AccountId32, MultiSignature, traits::Verify};
    // Independent Python encoder. Lines are preimage, digest, signature,
    // and call arguments (without pallet and call indices).
    let vector: Vec<Vec<u8>> = include_str!("../../../../protocol/batch-leaf-v1.hex")
        .lines()
        .map(|s| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect();
    let account = AccountId32::new(
        sr25519::Pair::from_seed(&core::array::from_fn(|i| i as u8))
            .public()
            .0,
    );
    let commitment = GradientCommitmentData {
        worker: account.clone(),
        task_id: 42,
        shard_index: 2,
        epoch: 7,
        num_samples: 32,
        num_steps: 50,
        dp_sigma_quantized: 1_000_000,
        dp_noise_commitment: [1; 32],
        vrf_output: Default::default(),
        submitted_at: 0,
        model_hash: [2; 32],
        verification_profile: VerificationProfile::V2Sketch,
        update_root: [3; 32],
        masked_payload_hash: [4; 32],
        params_id: [5; 32],
        vector_meta: Some(VectorCommitmentMetaData {
            vector_len: 1024,
            chunk_count: 4,
            quantization_version: 1,
            payload_root: Some([6; 32]),
        }),
        dp_policy: Some(crate::DpPolicyData {
            sample_rate_milli: 100,
            clip_norm_quantized: 1_000_000,
            accountant_id: 1,
        }),
        transcript_meta: Some(crate::TrainingTranscriptMetaData {
            training_commitment: [7; 32],
            transcript_root: [8; 32],
            num_leaves: 50,
            scale_log2: 16,
        }),
    };
    let genesis = [0xabu8; 32];
    let preimage = (
        b"FLCHAIN-BATCH-LEAF-V1".as_slice(),
        14u32,
        genesis.as_slice(),
        &commitment,
    )
        .encode();
    assert_eq!(preimage, vector[0]);
    let digest = crate::batch_leaf_message(14, &genesis, &commitment);
    assert_eq!(digest.as_slice(), vector[1].as_slice());
    assert_ne!(digest, sp_io::hashing::blake2_256(&preimage.encode()));
    let signature = MultiSignature::decode(&mut &vector[2][..]).unwrap();
    assert!(signature.verify(&digest[..], &account));
    assert!(!signature.verify(
        &crate::batch_leaf_message(13, &genesis, &commitment)[..],
        &account
    ));
    let leaf = crate::SignedLeafData {
        commitment,
        signature,
    };
    assert_eq!((42u64, 7u32, vec![leaf]).encode(), vector[3]);
}

#[test]
fn unselected_batch_leaf_can_receive_one_anomaly_audit() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let assignments = setup_batch_task(&[1, 2, 3, 4]);
        let (worker, shard) = assignments[0];
        let mut commitment = batch_commitment(worker, shard);
        commitment.transcript_meta = Some(valid_transcript_meta(commitment.num_steps));
        let leaf = sign_leaf(worker, commitment);
        assert_ok!(FlPow::submit_commitment_batch(
            RuntimeOrigin::signed(worker),
            0,
            1,
            batch(vec![leaf])
        ));
        let first = FlPow::queued_audit_selections(4).remove(0);
        let entropy = (0..=u8::MAX)
            .map(|b| [b; 32])
            .find(|bytes| !FlPow::audit_selection_draw(&first, bytes).2)
            .unwrap();
        System::set_block_number(4);
        crate::AuditSelectionEntropy::<Test>::insert(4, entropy);
        let _ = <FlPow as Hooks<u64>>::on_initialize(4);
        assert!(FlPow::pending_audits(0).is_empty());
        assert_ok!(FlPow::request_anomaly_audit(0, &worker, 1, shard));
        assert_ok!(FlPow::request_anomaly_audit(0, &worker, 1, shard));
        let queued = FlPow::queued_audit_selections(5);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].vrf_pre_output, [0u8; 32]);
        assert_eq!(queued[0].submitted_at, 4);
        assert_eq!(queued[0].worker, worker);
        let mut other = queued[0].clone();
        other.worker = assignments[1].0;
        assert_ne!(
            crate::derive_delayed_audit_output(&other, &entropy),
            crate::derive_delayed_audit_output(&queued[0], &entropy)
        );
    });
}

#[test]
fn bad_last_leaf_reverts_a_full_cross_shard_batch() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let workers: Vec<_> = (1u64..=32).collect();
        let assignments = setup_batch_cohort(&workers, 8);
        assert_eq!(assignments.len(), 32);
        let leader = assignments[0].0;
        let leaves: Vec<_> = assignments
            .iter()
            .map(|&(who, shard)| sign_leaf(who, batch_commitment(who, shard)))
            .collect();
        let mut bad = leaves.clone();
        bad[31].commitment.num_samples += 1;
        assert_noop!(
            FlPow::submit_commitment_batch(RuntimeOrigin::signed(leader), 0, 1, batch(bad)),
            crate::Error::<Test>::InvalidLeafSignature,
        );
        assert!(FlPow::verified_commitments(0).is_empty());
        assert_eq!(FlPow::pending_selections_by_task(0), 0);
        assert_ok!(FlPow::submit_commitment_batch(
            RuntimeOrigin::signed(leader),
            0,
            1,
            batch(leaves)
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 32);
        assert_eq!(FlPow::pending_selections_by_task(0), 32);
    });
}

#[test]
fn full_epochs_rotate_atomically_and_pinned_evidence_cannot_be_overwritten() {
    new_test_ext().execute_with(|| {
        System::set_block_number(3);
        let workers: Vec<_> = (1..=80).collect();
        let rows = setup_batch_grid(
            &workers,
            5,
            vec![
                59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
            ],
        );
        assert_eq!(rows.len(), 80);
        let submit = |epoch, chunk: &[(u64, u16)]| {
            let leaves = chunk
                .iter()
                .map(|&(w, s)| sign_leaf(w, batch_commitment(w, s)))
                .collect();
            FlPow::submit_commitment_batch(
                RuntimeOrigin::signed(rows[0].0),
                0,
                epoch,
                batch(leaves),
            )
        };
        for epoch in 1..=4 {
            for chunk in rows.chunks(32) {
                assert_ok!(submit(epoch, chunk));
            }
            assert_eq!(FlPow::verified_commitments(0).len(), 80);
            for old in 1..=epoch {
                assert_eq!(FlPow::commitments_at(0, old).len(), 80);
            }
            assert_ok!(FlPow::advance_task_epoch(RuntimeOrigin::signed(42), 0));
        }
        assert_noop!(
            submit(5, &rows[..1]),
            crate::Error::<Test>::CommitmentHistoryFull
        );
        let prune = || FlPow::prune_verified_commitments(RuntimeOrigin::signed(42), 0, 3);
        assert_ok!(prune());
        assert_eq!(FlPow::commitments_at(0, 1).len(), 80);
        // Model the end of delayed selection for epoch 2. Epoch 1 is still
        // pinned, but pruning must make progress behind that page.
        for &w in &workers {
            crate::PendingSelectionsByEpochWorker::<Test>::remove(2, w);
        }
        assert_ok!(prune());
        assert!(FlPow::commitments_at(0, 2).is_empty());
        assert_eq!(FlPow::commitments_at(0, 1).len(), 80);
        assert_ok!(submit(5, &rows[..1]));
        assert_eq!(FlPow::commitments_at(0, 4).len(), 80);
        assert_eq!(FlPow::commitments_at(0, 5).len(), 1);
    });
}
