use crate as flchain_aggregation;

use flchain_task_registry as pallet_task_registry;
use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstBool, ConstU16, ConstU32, ConstU128},
};
use sp_runtime::BuildStorage;

use crate::{RoundContext, RoundPhase};
use pallet_task_registry::{CreateTaskParams, SketchConfig, VerificationProfile};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        TaskRegistry: pallet_task_registry,
        Aggregation: flchain_aggregation,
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

impl pallet_task_registry::Config for Test {
    type MaxModelNameLen = ConstU32<32>;
    type MaxCrtPrimes = ConstU32<8>;
    type MaxAssignmentsPerTask = ConstU32<8>;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<true>;
    type Currency = Balances;
    type MinWorkerBond = ConstU128<1_000>;
    type MinAggregatorBond = ConstU128<5_000>;
    type MaxCheckpointCidLen = ConstU32<96>;
    type MinTaskRewardBudget = ConstU128<10_000>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

impl crate::Config for Test {
    type FlProtocolVersion = ConstU32<1>;
    type MaxAttemptsPerRound = ConstU32<3>;
    type PhaseTimeoutBlocks = ConstU32<10>;
    type DefaultRoundIntervalBlocks = ConstU32<5>;
    type RetentionRounds = ConstU32<2>;
    type AllowUnattestedFinalize = ConstBool<true>;
}

const CREATOR: u64 = 50;
const BUDGET: u128 = 10_000;
/// The two bonded aggregators of the standard fixture.
const AGG_A: u64 = 9;
const AGG_B: u64 = 10;
/// A signed non-aggregator account used for permissionless cranks.
const ANYONE: u64 = 42;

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

fn task_params(
    profile: VerificationProfile,
) -> CreateTaskParams<BoundedVec<u8, ConstU32<32>>, BoundedVec<u64, ConstU32<8>>> {
    CreateTaskParams {
        epoch: 1,
        model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
        parameter_count: 1_000_000,
        num_shards: 1,
        model_hash: [3u8; 32],
        min_train_steps: 50,
        crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
        verification_profile: profile,
        sketch_config: match profile {
            VerificationProfile::V2Sketch => Some(v2_sketch_config()),
            VerificationProfile::V1Norm => None,
        },
    }
}

fn new_test_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    pallet_balances::GenesisConfig::<Test> {
        balances: (1u64..=100).map(|a| (a, 1_000_000u128)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis");
    crate::pallet::GenesisConfig::<Test> {
        allow_unattested_finalize: true,
        _config: Default::default(),
    }
    .assimilate_storage(&mut storage)
    .expect("aggregation genesis");
    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| System::set_block_number(1));
    ext
}

/// Create + assign a V2 task (id 0) with one registered worker and two
/// bonded aggregators.
fn setup_v2_task() -> u64 {
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(1),
        48,
        2_000,
        9_500,
        2,
    ));
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        task_params(VerificationProfile::V2Sketch),
        BUDGET,
    ));
    let task_id = TaskRegistry::next_task_id() - 1;
    assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), task_id));
    if !pallet_task_registry::AggregatorBonds::<Test>::contains_key(AGG_A) {
        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(AGG_A)));
        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(AGG_B)));
    }
    task_id
}

fn current_leader(task_id: u64) -> u64 {
    Aggregation::rounds(task_id).expect("round exists").leader
}

fn other_aggregator(leader: u64) -> u64 {
    if leader == AGG_A { AGG_B } else { AGG_A }
}

/// Drive the current attempt from Open all the way to Finalized.
fn run_round_to_finalized(task_id: u64) {
    let leader = current_leader(task_id);
    assert_ok!(Aggregation::close_commits(
        RuntimeOrigin::signed(leader),
        task_id
    ));
    assert_ok!(Aggregation::finalize_seed(
        RuntimeOrigin::signed(leader),
        task_id
    ));
    assert_ok!(Aggregation::propose_aggregate(
        RuntimeOrigin::signed(leader),
        task_id,
        [1u8; 32],
        [2u8; 32],
        [3u8; 32],
        b"bafy-checkpoint".to_vec(),
        [4u8; 32],
    ));
    assert_ok!(Aggregation::finalize_unattested(
        RuntimeOrigin::signed(ANYONE),
        task_id
    ));
}

// ---------------------------------------------------------------------------
// Round opening / cadence
// ---------------------------------------------------------------------------

#[test]
fn crank_opens_round_one_for_assigned_v2_task() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        let state = Aggregation::rounds(task).expect("round opened");
        assert_eq!(state.round_id, 1);
        assert_eq!(state.attempt, 1);
        assert_eq!(state.phase, RoundPhase::Open);
        assert!(state.leader == AGG_A || state.leader == AGG_B);
        assert_eq!(state.opened_at, 1);
        assert_eq!(state.phase_deadline, 11);
        assert!(state.seed.is_none());
        assert!(state.proposal.is_none());
    });
}

#[test]
fn crank_rejects_v1_pending_and_missing_tasks() {
    new_test_ext().execute_with(|| {
        // Unknown task.
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), 99),
            crate::Error::<Test>::TaskNotFound,
        );

        // V1 tasks keep the legacy fl-pow path.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            48,
            2_000,
            9_500,
            2,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            task_params(VerificationProfile::V1Norm),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(AGG_A)));
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), 0),
            crate::Error::<Test>::NotSketchTask,
        );

        // Pending (unassigned) V2 tasks cannot open rounds.
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            task_params(VerificationProfile::V2Sketch),
            BUDGET,
        ));
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), 1),
            crate::Error::<Test>::TaskNotAssignable,
        );
    });
}

#[test]
fn crank_requires_bonded_aggregators() {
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
            task_params(VerificationProfile::V2Sketch),
            BUDGET,
        ));
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), 0),
            crate::Error::<Test>::NoAggregators,
        );
    });
}

#[test]
fn next_round_opens_only_after_interval() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        System::set_block_number(3);
        run_round_to_finalized(task);

        // Finalized at block 3; default interval is 5 blocks.
        System::set_block_number(7);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::IntervalNotElapsed,
        );

        System::set_block_number(8);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let state = Aggregation::rounds(task).expect("round 2");
        assert_eq!(state.round_id, 2);
        assert_eq!(state.attempt, 1);
        assert_eq!(state.phase, RoundPhase::Open);
    });
}

#[test]
fn round_interval_is_task_configurable_by_creator_or_root_only() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();

        assert_noop!(
            Aggregation::set_round_interval(RuntimeOrigin::signed(ANYONE), task, 20),
            crate::Error::<Test>::NotTaskOwner,
        );
        assert_noop!(
            Aggregation::set_round_interval(RuntimeOrigin::signed(CREATOR), 99, 20),
            crate::Error::<Test>::TaskNotFound,
        );
        assert_noop!(
            Aggregation::set_round_interval(RuntimeOrigin::signed(CREATOR), task, 0),
            crate::Error::<Test>::InvalidInterval,
        );
        assert_ok!(Aggregation::set_round_interval(
            RuntimeOrigin::signed(CREATOR),
            task,
            20
        ));
        assert_eq!(Aggregation::round_interval_blocks(task), 20);

        // The custom cadence actually gates the next round.
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        run_round_to_finalized(task);
        System::set_block_number(20);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::IntervalNotElapsed,
        );
        System::set_block_number(21);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        // Root override also works.
        assert_ok!(Aggregation::set_round_interval(RuntimeOrigin::root(), task, 7));
        assert_eq!(Aggregation::round_interval_blocks(task), 7);
    });
}

// ---------------------------------------------------------------------------
// Happy path + illegal transitions
// ---------------------------------------------------------------------------

#[test]
fn full_happy_path_finalizes_checkpoint_and_advances_epoch() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch_before = TaskRegistry::tasks(task).expect("task").epoch;
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let leader = current_leader(task);

        assert_ok!(Aggregation::close_commits(RuntimeOrigin::signed(leader), task));
        assert_eq!(
            Aggregation::rounds(task).expect("state").phase,
            RoundPhase::CommitClosed
        );

        assert_ok!(Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task));
        let state = Aggregation::rounds(task).expect("state");
        assert_eq!(state.phase, RoundPhase::SeedFinalized);
        assert!(state.seed.is_some());

        // No canonical checkpoint before Finalized.
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        assert_eq!(
            Aggregation::rounds(task).expect("state").phase,
            RoundPhase::Attesting
        );
        assert!(Aggregation::canonical_checkpoint(task).is_none());

        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task).expect("state");
        assert_eq!(state.phase, RoundPhase::Finalized);
        assert_eq!(state.ended_at, Some(1));

        // Checkpoint pointer set exactly on Finalized.
        let (round_id, cid) = Aggregation::canonical_checkpoint(task).expect("checkpoint");
        assert_eq!(round_id, 1);
        assert_eq!(cid.to_vec(), b"bafy-checkpoint".to_vec());

        // Outcome archived with the proposal.
        let outcome = Aggregation::round_outcomes(task, 1).expect("outcome");
        assert_eq!(outcome.phase, RoundPhase::Finalized);
        assert_eq!(outcome.attempt, 1);
        let proposal = outcome.proposal.expect("proposal");
        assert_eq!(proposal.participant_root, [1u8; 32]);
        assert_eq!(proposal.transcript_root, [2u8; 32]);
        assert_eq!(proposal.aggregate_sketch_hash, [3u8; 32]);
        assert_eq!(proposal.da_manifest_hash, [4u8; 32]);

        // Finalized round drives the training epoch (V2 path).
        assert_eq!(
            TaskRegistry::tasks(task).expect("task").epoch,
            epoch_before + 1
        );

        // The epoch->round index for the rewards settlement gate maps the
        // aggregated epoch (pre-advance) to this round; the outcome carries
        // the same epoch for prune-time cleanup.
        assert_eq!(outcome.task_epoch, Some(epoch_before));
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, epoch_before),
            Some(1)
        );
        assert!(Aggregation::is_epoch_round_finalized(task, epoch_before));
        assert!(!Aggregation::is_epoch_round_finalized(task, epoch_before + 1));
    });
}

#[test]
fn illegal_and_duplicate_transitions_are_rejected() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();

        // No round yet: all transition calls fail.
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(AGG_A), task),
            crate::Error::<Test>::RoundNotFound,
        );
        assert_noop!(
            Aggregation::finalize_unattested(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::RoundNotFound,
        );

        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let leader = current_leader(task);

        // Skipping forward is rejected.
        assert_noop!(
            Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(leader),
                task,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"cid".to_vec(),
                [4u8; 32],
            ),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_noop!(
            Aggregation::finalize_unattested(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::PhaseMismatch,
        );

        // Duplicate (replayed) transitions are rejected: states only move
        // forward.
        assert_ok!(Aggregation::close_commits(RuntimeOrigin::signed(leader), task));
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(leader), task),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_ok!(Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task));
        assert_noop!(
            Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"cid".to_vec(),
            [4u8; 32],
        ));
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(leader),
                task,
                [9u8; 32],
                [9u8; 32],
                [9u8; 32],
                b"other".to_vec(),
                [9u8; 32],
            ),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_noop!(
            Aggregation::finalize_unattested(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::PhaseMismatch,
        );

        // Backward transitions are impossible after Finalized too.
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(leader), task),
            crate::Error::<Test>::PhaseMismatch,
        );
    });
}

#[test]
fn oversized_checkpoint_cid_is_rejected() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(RuntimeOrigin::signed(leader), task));
        assert_ok!(Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task));
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(leader),
                task,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                vec![7u8; 97],
                [4u8; 32],
            ),
            crate::Error::<Test>::CheckpointCidTooLong,
        );
    });
}

#[test]
fn non_leader_cannot_drive_transitions() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let leader = current_leader(task);
        let follower = other_aggregator(leader);

        // The follower is bonded, but not this attempt's leader.
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(follower), task),
            crate::Error::<Test>::NotRoundLeader,
        );
        assert_ok!(Aggregation::close_commits(RuntimeOrigin::signed(leader), task));
        assert_noop!(
            Aggregation::finalize_seed(RuntimeOrigin::signed(follower), task),
            crate::Error::<Test>::NotRoundLeader,
        );
        assert_ok!(Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task));
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(follower),
                task,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"cid".to_vec(),
                [4u8; 32],
            ),
            crate::Error::<Test>::NotRoundLeader,
        );
    });
}

#[test]
fn finalize_unattested_is_gated_by_chain_flag() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(RuntimeOrigin::signed(leader), task));
        assert_ok!(Aggregation::finalize_seed(RuntimeOrigin::signed(leader), task));
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"cid".to_vec(),
            [4u8; 32],
        ));

        // Production posture: the flag is off, the bridge is unavailable.
        crate::AllowUnattested::<Test>::put(false);
        assert_noop!(
            Aggregation::finalize_unattested(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::UnattestedFinalizeDisabled,
        );
        crate::AllowUnattested::<Test>::put(true);
        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
    });
}

// ---------------------------------------------------------------------------
// Timeouts, retries, leader rotation
// ---------------------------------------------------------------------------

#[test]
fn crank_before_deadline_is_rejected() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        // Deadline is block 11; at the deadline the leader still owns it.
        System::set_block_number(11);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::DeadlineNotReached,
        );
    });
}

#[test]
fn timeout_archives_attempt_and_rotates_leader_mid_round() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let first_leader = current_leader(task);

        // Progress mid-round, then stall in CommitClosed.
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(first_leader),
            task
        ));

        System::set_block_number(20);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        // The failed attempt is archived exactly as it was, phase included.
        let history = Aggregation::attempt_history(task, 1);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].attempt, 1);
        assert_eq!(history[0].leader, first_leader);
        assert_eq!(history[0].reached_phase, RoundPhase::CommitClosed);
        assert_eq!(history[0].final_phase, RoundPhase::TimedOut);
        assert_eq!(history[0].closed_at, 20);

        // A NEW attempt with a rotated leader starts from Open — no state
        // of the previous attempt is resumed.
        let state = Aggregation::rounds(task).expect("state");
        assert_eq!(state.round_id, 1);
        assert_eq!(state.attempt, 2);
        assert_eq!(state.phase, RoundPhase::Open);
        assert_eq!(state.leader, other_aggregator(first_leader));
        assert!(state.seed.is_none());
        assert!(state.proposal.is_none());

        // The deposed leader can no longer drive the round.
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(first_leader), task),
            crate::Error::<Test>::NotRoundLeader,
        );

        // The takeover leader completes the round on the new attempt.
        run_round_to_finalized(task);
        let outcome = Aggregation::round_outcomes(task, 1).expect("outcome");
        assert_eq!(outcome.attempt, 2);
        assert_eq!(outcome.phase, RoundPhase::Finalized);
        // History still holds the failed attempt (not overwritten).
        assert_eq!(Aggregation::attempt_history(task, 1).len(), 1);
    });
}

#[test]
fn exhausted_attempts_close_the_round_and_cadence_continues() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        // Time out attempts 1..=3 (MaxAttemptsPerRound = 3).
        let mut now = 1u64;
        for expected_attempt in 1..=3u32 {
            assert_eq!(
                Aggregation::rounds(task).expect("state").attempt,
                expected_attempt
            );
            now += 11;
            System::set_block_number(now);
            assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        }

        let state = Aggregation::rounds(task).expect("state");
        assert_eq!(state.phase, RoundPhase::Closed);
        assert_eq!(state.ended_at, Some(now));
        assert_eq!(Aggregation::attempt_history(task, 1).len(), 3);
        let outcome = Aggregation::round_outcomes(task, 1).expect("outcome");
        assert_eq!(outcome.phase, RoundPhase::Closed);
        assert!(outcome.proposal.is_none());

        // A Closed round never touches the checkpoint, the epoch, or the
        // epoch->round settlement index.
        assert!(Aggregation::canonical_checkpoint(task).is_none());
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 1);
        assert!(outcome.task_epoch.is_none());
        assert!(!Aggregation::is_epoch_round_finalized(task, 1));

        // Cadence continues: round 2 opens after the interval.
        System::set_block_number(now + 5);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let state = Aggregation::rounds(task).expect("state");
        assert_eq!(state.round_id, 2);
        assert_eq!(state.attempt, 1);
        assert_eq!(state.phase, RoundPhase::Open);
    });
}

// ---------------------------------------------------------------------------
// RoundContext / replay domains
// ---------------------------------------------------------------------------

#[test]
fn round_context_binds_round_attempt_shard_and_task() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert!(Aggregation::round_context(task, 0).is_none());
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        let ctx = Aggregation::round_context(task, 0).expect("context");
        assert_eq!(ctx.protocol_version, 1);
        assert_eq!(ctx.task_id, task);
        assert_eq!(ctx.round_id, 1);
        assert_eq!(ctx.attempt, 1);
        assert_eq!(ctx.shard_id, 0);
        assert_eq!(ctx.model_hash, [3u8; 32]);
        assert_eq!(ctx.params_id, [7u8; 32]);
        assert_eq!(ctx.verification_profile, VerificationProfile::V2Sketch);

        // Deterministic hash; shard separation.
        assert_eq!(ctx.hash(), ctx.clone().hash());
        let ctx_shard1 = Aggregation::round_context(task, 1).expect("context");
        assert_ne!(ctx.hash(), ctx_shard1.hash());

        // Attempt bump (retry) changes the domain: a proof for attempt 1
        // cannot be replayed into attempt 2.
        System::set_block_number(20);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let ctx_attempt2 = Aggregation::round_context(task, 0).expect("context");
        assert_eq!(ctx_attempt2.attempt, 2);
        assert_ne!(ctx.hash(), ctx_attempt2.hash());

        // Round bump changes the domain: no cross-round replay.
        run_round_to_finalized(task);
        System::set_block_number(40);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        let ctx_round2 = Aggregation::round_context(task, 0).expect("context");
        assert_eq!(ctx_round2.round_id, 2);
        assert_ne!(ctx_attempt2.hash(), ctx_round2.hash());

        // Manual construction reproduces the canonical hash (golden check
        // for the Python reimplementation contract).
        let manual = RoundContext {
            protocol_version: 1,
            genesis_hash: Aggregation::genesis_hash_bytes(),
            task_id: task,
            round_id: 2,
            attempt: 1,
            shard_id: 0,
            model_hash: [3u8; 32],
            params_id: [7u8; 32],
            verification_profile: VerificationProfile::V2Sketch,
        };
        assert_eq!(manual, ctx_round2);
        assert_eq!(manual.hash(), ctx_round2.hash());
    });
}

// ---------------------------------------------------------------------------
// Independence across tasks
// ---------------------------------------------------------------------------

#[test]
fn one_stuck_task_does_not_block_another() {
    new_test_ext().execute_with(|| {
        let task_a = setup_v2_task();
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::signed(CREATOR),
            task_params(VerificationProfile::V2Sketch),
            BUDGET,
        ));
        let task_b = TaskRegistry::next_task_id() - 1;
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), task_b));

        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task_a));
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task_b));

        // Task A stalls in Open forever; task B finalizes normally.
        run_round_to_finalized(task_b);
        assert_eq!(
            Aggregation::rounds(task_b).expect("state").phase,
            RoundPhase::Finalized
        );
        assert!(Aggregation::canonical_checkpoint(task_b).is_some());
        assert_eq!(
            Aggregation::rounds(task_a).expect("state").phase,
            RoundPhase::Open
        );
        assert!(Aggregation::canonical_checkpoint(task_a).is_none());

        // And task B's next round opens on schedule regardless of task A.
        System::set_block_number(6);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task_b));
        assert_eq!(Aggregation::rounds(task_b).expect("state").round_id, 2);
    });
}

// ---------------------------------------------------------------------------
// Settlement + retention pruning
// ---------------------------------------------------------------------------

#[test]
fn settle_requires_finalized_outcome_and_is_idempotent_rejecting() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        // No outcome yet.
        assert_noop!(
            Aggregation::settle_round(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::RoundOutcomeNotFound,
        );

        run_round_to_finalized(task);
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        let outcome = Aggregation::round_outcomes(task, 1).expect("outcome");
        assert_eq!(outcome.phase, RoundPhase::Settled);
        assert!(outcome.settled_at.is_some());
        assert_eq!(
            Aggregation::rounds(task).expect("state").phase,
            RoundPhase::Settled
        );

        // Double settle rejected.
        assert_noop!(
            Aggregation::settle_round(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::RoundNotFinalized,
        );
    });
}

#[test]
fn settled_closed_rounds_prune_only_after_retention() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let mut now = 1u64;

        // Round 1: finalize + settle.
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        run_round_to_finalized(task);
        assert_ok!(Aggregation::settle_round(RuntimeOrigin::signed(ANYONE), task, 1));

        // Round 2: finalize but do NOT settle.
        now += 5;
        System::set_block_number(now);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));
        run_round_to_finalized(task);

        // Retention (2 rounds) not elapsed for round 1: 1 + 2 > 2.
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::RetentionNotElapsed,
        );

        // Round 3 opens: now 1 + 2 <= 3, round 1 becomes prunable.
        now += 5;
        System::set_block_number(now);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task));

        // Unsettled Finalized rounds are not prunable even past retention.
        run_round_to_finalized(task);
        now += 5;
        System::set_block_number(now);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task)); // round 4
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 2),
            crate::Error::<Test>::RoundNotPrunable,
        );

        // The current round can never be pruned.
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 4),
            crate::Error::<Test>::RoundStillCurrent,
        );

        // Settled + past retention: pruned.
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert_ok!(Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 1));
        assert!(Aggregation::round_outcomes(task, 1).is_none());
        assert!(Aggregation::attempt_history(task, 1).is_empty());
        // The pruned round's epoch->round settlement index entry goes too.
        assert!(!Aggregation::is_epoch_round_finalized(task, 1));
        // Checkpoint pointer untouched by pruning (holds its own CID copy).
        assert!(Aggregation::canonical_checkpoint(task).is_some());

        // Root may bypass retention (but not the settled/closed gate).
        assert_ok!(Aggregation::settle_round(RuntimeOrigin::signed(ANYONE), task, 3));
        assert_ok!(Aggregation::prune_round(RuntimeOrigin::root(), task, 3));
        assert!(Aggregation::round_outcomes(task, 3).is_none());
    });
}
