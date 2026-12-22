use crate as flchain_aggregation;

use flchain_task_registry as pallet_task_registry;
use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstBool, ConstU16, ConstU32, ConstU128, Get},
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

pub struct MockTaskCompletionObserver;
impl pallet_task_registry::TaskCompletionObserver for MockTaskCompletionObserver {
    fn on_requested(
        task_id: pallet_task_registry::TaskId,
        drain_epoch: u32,
    ) -> frame_support::dispatch::DispatchResult {
        Aggregation::begin_completion_drain(task_id, drain_epoch)
    }

    fn on_completed(task_id: pallet_task_registry::TaskId, drain_epoch: u32) {
        Aggregation::finish_completion_drain(task_id, drain_epoch);
    }
}

impl pallet_task_registry::Config for Test {
    type MaxTrainSteps = ConstU32<500>;
    type RewardsActive = frame_support::traits::ConstBool<true>;
    type MinVerifierBond = ConstU128<1_000>;
    type MaxVerifiers = ConstU32<64>;
    type MaxModelNameLen = ConstU32<32>;
    type MaxCrtPrimes = ConstU32<8>;
    type MaxAssignmentsPerTask = ConstU32<8>;
    type MinWorkersPerShard = ConstU32<1>;
    type MaxActiveTasks = ConstU32<8>;
    type EpochProvider = ConstU32<0>;
    type TaskEpochObserver = ();
    type TaskCompletionGuard = ();
    type WorkerUnbondGuard = ();
    type VerifierUnbondGuard = ();
    type TaskRuntimeFingerprint = ();
    type TaskCompletionObserver = MockTaskCompletionObserver;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<true>;
    type Currency = Balances;
    type WeightInfo = ();
    type MinWorkerBond = ConstU128<1_000>;
    type EconomicSafetyMarginX100 = ConstU32<300>;
    type AuditProbabilityBps = ConstU16<2_500>;
    type AuditFailureSlashBps = ConstU16<1_000>;
    type MaxRewardPerCommitment = frame_support::traits::ConstU128<1>;
    type AllowUnpricedTasks = frame_support::traits::ConstBool<true>;
    type MinAggregatorBond = ConstU128<5_000>;
    type DefaultUnbondingDelayBlocks = frame_support::traits::ConstU64<0>;
    type TaskCompletionCooldownBlocks = frame_support::traits::ConstU64<0>;
    type MaxCheckpointCidLen = ConstU32<96>;
    type MinTaskRewardBudget = ConstU128<10_000>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

frame_support::parameter_types! {
    pub static FlProtocolVersionForTest: u32 = 1;
    pub static RetainRewardAlignment: bool = true;
}

impl frame_support::traits::Contains<(u64, u32)> for RetainRewardAlignment {
    fn contains(_: &(u64, u32)) -> bool {
        RetainRewardAlignment::get()
    }
}

std::thread_local! {
    static ANOMALY_REQUESTS: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    static ANOMALY_VERDICTS: std::cell::RefCell<Vec<(u64, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
    static ANOMALY_REQUEST_ACCEPTED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}
pub struct MockAnomalyAudit;
impl crate::AnomalyAuditProvider<u64> for MockAnomalyAudit {
    fn request(_: u64, _: u32, _: u16, worker: &u64) -> bool {
        ANOMALY_REQUESTS.with(|r| r.borrow_mut().push(*worker));
        ANOMALY_REQUEST_ACCEPTED.with(|accepted| accepted.get())
    }
    fn verdict(_: u64, _: u32, _: u16, worker: &u64) -> Option<bool> {
        ANOMALY_VERDICTS.with(|r| {
            r.borrow()
                .iter()
                .find(|(w, _)| w == worker)
                .map(|(_, v)| *v)
        })
    }
}

impl crate::Config for Test {
    type RewardAlignmentRetention = RetainRewardAlignment;
    type AnomalyAudit = MockAnomalyAudit;
    type AnomalyAuditTimeoutBlocks = ConstU32<100>;
    type FlProtocolVersion = FlProtocolVersionForTest;
    type MaxAttemptsPerRound = ConstU32<3>;
    type PhaseTimeoutBlocks = ConstU32<10>;
    type LossReportWindowBlocks = ConstU32<20>;
    type DefaultRoundIntervalBlocks = ConstU32<5>;
    type RetentionRounds = ConstU32<2>;
    // M7: seed entropy comes from the block hash 3 blocks below the head.
    type SeedFinalityLagBlocks = ConstU32<3>;
    type AllowUnattestedFinalize = ConstBool<true>;
    type MaxOpenedCoords = ConstU32<256>;
    type MaxOpeningProofDepth = ConstU32<40>;
    type MaxOpeningSaltBytes = ConstU32<64>;
    type MaxRoundParticipants = ConstU32<8>;
    type MaxOpeningsClear = ConstU32<8>;
    type MaxAlignmentEntriesPerEpoch = ConstU32<64>;
    type OutlierTauX100 = ConstU32<350>;
    type OutlierCoordBudgetBps = ConstU16<2_000>;
    type OutlierMadFloorBps = ConstU16<100>;
    type MinRobustCohort = ConstU32<5>;
    type AlignmentCapX100 = ConstU32<400>;
    type CommitmentSource = MockCommitments;
    type SketchStatus = MockSketchStatus;
    type AttestationCommittee = MockCommittee;
    type MaxAttestationCommitteeSize = ConstU32<32>;
    type MaxAttestationVotes = ConstU32<8>;
    type LeaderSignature = MockLeaderSignature;
    type WrongAggregateSlashBps = ConstU32<3_000>;
    type ConflictingProposalSlashBps = ConstU32<3_000>;
    type SelectiveOmissionSlashBps = ConstU32<2_000>;
    type WithholdingSlashBps = ConstU32<200>;
    type MaxTaskShards = ConstU32<8>;
    type WeightInfo = ();
}

// --- M4 mocks: attestation committee + deterministic signature verifier ----

std::thread_local! {
    static COMMITTEE: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Default three-member committee used by the attestation tests.
const COMMITTEE_MEMBERS: [u64; 3] = [101, 102, 103];

fn set_committee(members: &[u64]) {
    COMMITTEE.with(|cell| *cell.borrow_mut() = members.to_vec());
}

pub struct MockCommittee;
impl crate::AttestationCommitteeProvider<u64> for MockCommittee {
    fn is_member(who: &u64) -> bool {
        COMMITTEE.with(|cell| cell.borrow().contains(who))
    }
    fn member_count() -> u32 {
        COMMITTEE.with(|cell| cell.borrow().len() as u32)
    }
    fn members() -> Vec<u64> {
        COMMITTEE.with(|cell| cell.borrow().clone())
    }
}

/// Deterministic stand-in for sr25519 verification: a "signature" is valid
/// iff its first 8 bytes are the signer's little-endian account id and the
/// next 32 bytes equal the message. Tests forge valid and invalid
/// signatures without real crypto (the runtime wires actual sr25519).
pub struct MockLeaderSignature;
impl crate::LeaderSignatureVerifier<u64> for MockLeaderSignature {
    fn verify(signer: &u64, message: &[u8; 32], signature: &[u8; 64]) -> bool {
        signature[0..8] == signer.to_le_bytes() && signature[8..40] == message[..]
    }
}

/// Forge a mock-valid leader signature over `message`.
fn mock_signature(signer: u64, message: &[u8; 32]) -> [u8; 64] {
    let mut signature = [0u8; 64];
    signature[0..8].copy_from_slice(&signer.to_le_bytes());
    signature[8..40].copy_from_slice(message);
    signature
}

// --- M3 mocks: fl-pow commitment source + rewards sketch-status sink -------

std::thread_local! {
    static V2_COMMITMENTS: std::cell::RefCell<
        Vec<(u64, u32, crate::V2CommitmentInfo<u64>)>,
    > = const { std::cell::RefCell::new(Vec::new()) };
    static SKETCH_VERIFIED: std::cell::RefCell<Vec<(u64, u32, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static FULL_COMMITMENT_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static SHARD_PRESENCE_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub struct MockCommitments;
impl crate::V2CommitmentProvider<u64> for MockCommitments {
    fn verified_v2_commitments(task_id: u64, epoch: u32) -> Vec<crate::V2CommitmentInfo<u64>> {
        FULL_COMMITMENT_READS.with(|count| count.set(count.get() + 1));
        V2_COMMITMENTS.with(|cell| {
            cell.borrow()
                .iter()
                .filter(|(task, ep, _)| *task == task_id && *ep == epoch)
                .map(|(_, _, info)| info.clone())
                .collect()
        })
    }

    fn verified_v2_commitment_shards(task_id: u64, epoch: u32) -> Vec<u16> {
        SHARD_PRESENCE_READS.with(|count| count.set(count.get() + 1));
        V2_COMMITMENTS.with(|cell| {
            let mut shards = Vec::new();
            for (_, _, info) in cell
                .borrow()
                .iter()
                .filter(|(task, ep, _)| *task == task_id && *ep == epoch)
            {
                if !shards.contains(&info.shard_index) {
                    shards.push(info.shard_index);
                }
            }
            shards
        })
    }
}

pub struct MockSketchStatus;
impl crate::SketchStatusNotifier<u64> for MockSketchStatus {
    fn note_sketch_verified(task_id: u64, epoch: u32, worker: &u64) {
        SKETCH_VERIFIED.with(|cell| cell.borrow_mut().push((task_id, epoch, *worker)));
    }
}

fn register_v2_commitment(task_id: u64, epoch: u32, info: crate::V2CommitmentInfo<u64>) {
    V2_COMMITMENTS.with(|cell| cell.borrow_mut().push((task_id, epoch, info)));
}

fn clear_mock_commitments() {
    V2_COMMITMENTS.with(|cell| cell.borrow_mut().clear());
    SKETCH_VERIFIED.with(|cell| cell.borrow_mut().clear());
    FULL_COMMITMENT_READS.with(|count| count.set(0));
    SHARD_PRESENCE_READS.with(|count| count.set(0));
}

fn reset_commitment_read_counts() {
    FULL_COMMITMENT_READS.with(|count| count.set(0));
    SHARD_PRESENCE_READS.with(|count| count.set(0));
}

fn commitment_read_counts() -> (u32, u32) {
    (
        FULL_COMMITMENT_READS.with(std::cell::Cell::get),
        SHARD_PRESENCE_READS.with(std::cell::Cell::get),
    )
}

/// Ensure a synthetic legacy V2.0 commitment (no vector metadata) exists for
/// `shard` of the task's current epoch, so the legacy skip path
/// (`propose_aggregate` from `SeedFinalized`) has a non-empty participant set
/// (MED-1: a shard with zero verified commitments must not finalize an empty
/// round). No-op when the test already registered a commitment for that
/// (task, epoch, shard) — the V2.1 tests are untouched.
fn ensure_legacy_commitment(task_id: u64, shard: u16) {
    ensure_legacy_commitment_for(task_id, shard, 1);
}

/// Same as [`ensure_legacy_commitment`] but for a chosen worker — used when
/// the shard must open while a specific worker stays a non-participant.
fn ensure_legacy_commitment_for(task_id: u64, shard: u16, worker: u64) {
    let epoch = TaskRegistry::tasks(task_id).unwrap().epoch;
    let registered = V2_COMMITMENTS.with(|cell| {
        cell.borrow()
            .iter()
            .any(|(t, e, info)| *t == task_id && *e == epoch && info.shard_index == shard)
    });
    if !registered {
        register_v2_commitment(
            task_id,
            epoch,
            crate::V2CommitmentInfo {
                worker,
                shard_index: shard,
                update_root: [1u8; 32],
                vector_len: None,
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
    }
}

fn sketch_verified_log() -> Vec<(u64, u32, u64)> {
    SKETCH_VERIFIED.with(|cell| cell.borrow().clone())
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
        sketch_dim: FIXTURE_SKETCH_DIM as u32,
        opened_coords_per_round: FIXTURE_SKETCH_DIM as u32,
        params_id: [7u8; 32],
        min_worker_stake: 1_000,
    }
}

fn task_params(
    profile: VerificationProfile,
) -> CreateTaskParams<BoundedVec<u8, ConstU32<32>>, BoundedVec<u64, ConstU32<8>>> {
    CreateTaskParams {
        task_profile: Default::default(),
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
        expected_round_cost: 0,
        privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
    }
}

pub(crate) fn new_test_ext() -> sp_io::TestExternalities {
    RetainRewardAlignment::set(true);
    ANOMALY_REQUESTS.with(|r| r.borrow_mut().clear());
    ANOMALY_REQUEST_ACCEPTED.with(|accepted| accepted.set(true));
    ANOMALY_VERDICTS.with(|r| r.borrow_mut().clear());
    FlProtocolVersionForTest::set(1);
    clear_mock_commitments();
    set_committee(&COMMITTEE_MEMBERS);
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
        paused: false,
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
    setup_v2_task_with_shards(1)
}

fn setup_v2_task_with_shards(num_shards: u16) -> u64 {
    const SHARD_PRIMES: [u64; 8] = [59, 61, 67, 71, 73, 79, 83, 89];
    assert!((1..=8).contains(&num_shards));
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(1),
        48,
        2_000,
        9_500,
        2,
    ));
    let mut params = task_params(VerificationProfile::V2Sketch);
    if num_shards != 1 {
        params.num_shards = num_shards;
        params.crt_primes =
            BoundedVec::try_from(SHARD_PRIMES[..num_shards as usize].to_vec()).expect("crt primes");
    }
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        params,
        BUDGET,
    ));
    let task_id = TaskRegistry::next_task_id() - 1;
    assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), task_id));
    if !pallet_task_registry::AggregatorBonds::<Test>::contains_key(AGG_A) {
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(AGG_A),
            None
        ));
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(AGG_B),
            None
        ));
    }
    task_id
}

fn current_leader(task_id: u64) -> u64 {
    Aggregation::rounds(task_id, 0)
        .expect("round exists")
        .leader
}

fn other_aggregator(leader: u64) -> u64 {
    if leader == AGG_A { AGG_B } else { AGG_A }
}

/// Drive the current attempt from Open all the way to Finalized.
fn run_round_to_finalized(task_id: u64) {
    ensure_legacy_commitment(task_id, 0);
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
fn crank_rejects_unknown_shard() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        // setup_v2_task creates a one-shard task, so shard 1 does not exist.
        assert_noop!(
            Aggregation::crank_round_shard(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::UnknownShard
        );
        assert!(Aggregation::rounds(task, 1).is_none());
        assert!(Aggregation::epoch_active_shards(task, 1).is_empty());
    });
}

#[test]
fn crank_opens_round_one_for_assigned_v2_task() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        let state = Aggregation::rounds(task, 0).expect("round opened");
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
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(AGG_A),
            None
        ));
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
        // spec 45: the dead-shard gate fires before the aggregator check —
        // seed a verified commitment so the NoAggregators path is the one
        // under test.
        ensure_legacy_commitment(0, 0);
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        System::set_block_number(3);
        run_round_to_finalized(task);

        // Finalized at block 3; default interval is 5 blocks.
        System::set_block_number(7);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::IntervalNotElapsed,
        );

        System::set_block_number(8);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).expect("round 2");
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);
        System::set_block_number(20);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::IntervalNotElapsed,
        );
        System::set_block_number(21);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // Root override also works.
        assert_ok!(Aggregation::set_round_interval(
            RuntimeOrigin::root(),
            task,
            7
        ));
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
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);

        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::CommitClosed
        );

        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        let state = Aggregation::rounds(task, 0).expect("state");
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
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::Attesting
        );
        assert!(Aggregation::canonical_checkpoint(task, 0).is_none());

        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).expect("state");
        assert_eq!(state.phase, RoundPhase::Finalized);
        assert_eq!(state.ended_at, Some(1));

        // Checkpoint pointer set exactly on Finalized.
        let (round_id, cid) = Aggregation::canonical_checkpoint(task, 0).expect("checkpoint");
        assert_eq!(round_id, 1);
        assert_eq!(cid.to_vec(), b"bafy-checkpoint".to_vec());

        // Outcome archived with the proposal.
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("outcome");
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
            Aggregation::finalized_epoch_rounds(task, epoch_before)
                .expect("epoch index")
                .into_inner(),
            vec![(0, 1)]
        );
        assert!(Aggregation::is_epoch_round_finalized(task, epoch_before));
        assert!(!Aggregation::is_epoch_round_finalized(
            task,
            epoch_before + 1
        ));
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

        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        ensure_legacy_commitment(task, 0);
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
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(leader), task),
            crate::Error::<Test>::PhaseMismatch,
        );
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        ensure_legacy_commitment(task, 0);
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        let follower = other_aggregator(leader);

        // The follower is bonded, but not this attempt's leader.
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(follower), task),
            crate::Error::<Test>::NotRoundLeader,
        );
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_noop!(
            Aggregation::finalize_seed(RuntimeOrigin::signed(follower), task),
            crate::Error::<Test>::NotRoundLeader,
        );
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        ensure_legacy_commitment(task, 0);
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let first_leader = current_leader(task);

        // Progress mid-round, then stall in CommitClosed.
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(first_leader),
            task
        ));

        System::set_block_number(20);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // The failed attempt is archived exactly as it was, phase included.
        let history = Aggregation::attempt_history((task, 0, 1));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].attempt, 1);
        assert_eq!(history[0].leader, first_leader);
        assert_eq!(history[0].reached_phase, RoundPhase::CommitClosed);
        assert_eq!(history[0].final_phase, RoundPhase::TimedOut);
        assert_eq!(history[0].closed_at, 20);

        // A NEW attempt with a rotated leader starts from Open — no state
        // of the previous attempt is resumed.
        let state = Aggregation::rounds(task, 0).expect("state");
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
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("outcome");
        assert_eq!(outcome.attempt, 2);
        assert_eq!(outcome.phase, RoundPhase::Finalized);
        // History still holds the failed attempt (not overwritten).
        assert_eq!(Aggregation::attempt_history((task, 0, 1)).len(), 1);
    });
}

#[test]
fn exhausted_attempts_close_the_round_and_cadence_continues() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // Time out attempts 1..=3 (MaxAttemptsPerRound = 3).
        let mut now = 1u64;
        for expected_attempt in 1..=3u32 {
            assert_eq!(
                Aggregation::rounds(task, 0).expect("state").attempt,
                expected_attempt
            );
            now += 11;
            System::set_block_number(now);
            ensure_legacy_commitment(task, 0);
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(ANYONE),
                task
            ));
        }

        let state = Aggregation::rounds(task, 0).expect("state");
        assert_eq!(state.phase, RoundPhase::Closed);
        assert_eq!(state.ended_at, Some(now));
        assert_eq!(Aggregation::attempt_history((task, 0, 1)).len(), 3);
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("outcome");
        assert_eq!(outcome.phase, RoundPhase::Closed);
        assert!(outcome.proposal.is_none());

        // A Closed round never touches the checkpoint or writes the
        // epoch->round settlement index. It retains the epoch it attempted
        // so completion/reward logic can recognize a terminal aggregation
        // failure instead of treating it as pending. Since spec 45 the
        // close also releases the shard from the epoch barrier; when every
        // expected shard has failed the dead epoch advances with nothing
        // produced (this task's only shard just Closed).
        assert!(Aggregation::canonical_checkpoint(task, 0).is_none());
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 2);
        assert_eq!(outcome.task_epoch, Some(1));
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert!(
            !Aggregation::is_epoch_round_terminal_failure(task, 1),
            "without a completion request, Closed is only an attempt-cycle terminal and cadence may recover"
        );

        // Cadence continues: round 2 opens after the interval.
        System::set_block_number(now + 5);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).expect("state");
        assert_eq!(state.round_id, 2);
        assert_eq!(state.attempt, 1);
        assert_eq!(state.phase, RoundPhase::Open);
    });
}

#[test]
fn crank_rejects_empty_shard_without_assigned_cohort() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        pallet_task_registry::TaskAssignments::<Test>::mutate(task, |assignments| {
            assignments.retain(|assignment| assignment.shard_index != 1);
        });
        ensure_legacy_commitment(task, 0);
        assert_noop!(
            Aggregation::crank_round_shard(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::ShardWithoutCommitments,
        );
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        let epoch = TaskRegistry::tasks(task).expect("task").epoch;
        let active = crate::EpochActiveShards::<Test>::get(task, epoch);
        assert!(active.contains(&0));
        assert!(!active.contains(&1));
        assert!(Aggregation::rounds(task, 1).is_none());
    });
}

#[test]
fn bootstrap_freezes_unopened_sibling_and_cannot_close_without_commitment() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert!(Aggregation::rounds(task, 1).is_none());
        assert_eq!(
            Aggregation::epoch_active_shards(task, epoch).into_inner(),
            vec![0, 1]
        );
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(current_leader(task)), task),
            crate::Error::<Test>::ShardWithoutCommitments
        );
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Open
        );
        run_round_to_finalized(task);
        assert_eq!(TaskRegistry::tasks(task).unwrap().epoch, epoch);
        assert!(Aggregation::epoch_barrier_pending(task, 0));
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).unwrap().epoch, epoch + 1);
        clear_mock_commitments();
        System::set_block_number(100);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(Aggregation::rounds(task, 0).unwrap().round_id, 2);
        assert_eq!(
            Aggregation::epoch_active_shards(task, epoch + 1).to_vec(),
            vec![0, 1]
        );
        assert_noop!(
            Aggregation::close_commits(RuntimeOrigin::signed(current_leader(task)), task),
            crate::Error::<Test>::ShardWithoutCommitments
        );
    });
}

#[test]
fn empty_bootstrap_timeout_never_slashes_or_finalizes_an_epoch() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let bonds = (
            TaskRegistry::aggregator_bonds(AGG_A),
            TaskRegistry::aggregator_bonds(AGG_B),
        );
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        for _ in 0..3 {
            let state = Aggregation::rounds(task, 0).unwrap();
            System::set_block_number(state.phase_deadline + 1);
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(ANYONE),
                task
            ));
        }
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Closed
        );
        assert_eq!(
            bonds,
            (
                TaskRegistry::aggregator_bonds(AGG_A),
                TaskRegistry::aggregator_bonds(AGG_B)
            )
        );
        assert_eq!(TaskRegistry::tasks(task).unwrap().epoch, epoch);
        assert!(!Aggregation::is_epoch_round_finalized(task, epoch));
        assert!(Aggregation::canonical_checkpoint(task, 0).is_none());
    });
}

#[test]
fn empty_epoch_cleanup_archives_authority_without_checkpoint_or_epoch_change() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        for shard in 0..2 {
            assert_ok!(Aggregation::crank_round_shard(
                RuntimeOrigin::signed(ANYONE),
                task,
                shard
            ));
        }
        assert_ok!(Aggregation::close_empty_epoch(task, epoch));
        for shard in 0..2 {
            assert_eq!(
                Aggregation::rounds(task, shard).unwrap().phase,
                RoundPhase::Closed
            );
            assert_eq!(
                Aggregation::round_outcomes((task, shard, 1))
                    .unwrap()
                    .task_epoch,
                Some(epoch)
            );
            assert!(Aggregation::canonical_checkpoint(task, shard).is_none());
        }
        assert!(Aggregation::epoch_active_shards(task, epoch).is_empty());
        assert_eq!(TaskRegistry::tasks(task).unwrap().epoch, epoch);
        assert!(!Aggregation::is_epoch_round_finalized(task, epoch));
    });
}

#[test]
fn empty_epoch_cleanup_refuses_work_progress_and_completion() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        crate::EpochShardProgress::<Test>::insert(
            task,
            epoch,
            BoundedVec::try_from(vec![(0, 1)]).unwrap(),
        );
        assert_noop!(
            Aggregation::close_empty_epoch(task, epoch),
            crate::Error::<Test>::EpochBarrierPending
        );
        crate::EpochShardProgress::<Test>::remove(task, epoch);
        ensure_legacy_commitment(task, 0);
        assert_noop!(
            Aggregation::close_empty_epoch(task, epoch),
            crate::Error::<Test>::ShardWithoutCommitments
        );
        clear_mock_commitments();
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));
        assert_noop!(
            Aggregation::close_empty_epoch(task, epoch),
            crate::Error::<Test>::TaskCompletionPending
        );
    });
}

#[test]
fn empty_bootstrap_drains_on_completion_without_retry_or_worker_fault() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));
        assert!(Aggregation::has_completion_work(task, epoch));
        System::set_block_number(Aggregation::rounds(task, 0).unwrap().phase_deadline + 1);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.phase, RoundPhase::Closed);
        assert_eq!(state.attempt, 1);
        assert!(!Aggregation::has_completion_work(task, epoch));
        assert!(!Aggregation::is_epoch_round_finalized(task, epoch));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, epoch));
    });
}

#[test]
fn empty_cleanup_failure_rolls_back_prior_shard_closure() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        for shard in 0..2 {
            assert_ok!(Aggregation::crank_round_shard(
                RuntimeOrigin::signed(ANYONE),
                task,
                shard
            ));
        }
        let state = Aggregation::rounds(task, 1).unwrap();
        let record = crate::AttemptRecordData {
            attempt: 1,
            leader: state.leader,
            reached_phase: RoundPhase::Open,
            final_phase: RoundPhase::TimedOut,
            opened_at: state.opened_at,
            closed_at: 1,
        };
        crate::AttemptHistory::<Test>::insert(
            (task, 1, 1),
            BoundedVec::try_from(vec![record; 3]).unwrap(),
        );
        assert_noop!(
            Aggregation::close_empty_epoch(task, epoch),
            crate::Error::<Test>::TooManyAttempts
        );
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Open
        );
        assert!(Aggregation::round_outcomes((task, 0, 1)).is_none());
    });
}

#[test]
fn closed_round_releases_shard_from_epoch_barrier() {
    // spec 45 regression: before the release, a shard whose round Closed
    // without finalizing stayed in EpochActiveShards forever — the barrier
    // could never complete, so the task's epoch was permanently wedged.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Exhaust shard 0's attempts: every timeout closes without an
        // outcome, and the round goes terminal Closed.
        let mut now = 1u64;
        for _ in 1..=3u32 {
            let state = Aggregation::rounds(task, 0).expect("state");
            now = now.max(state.phase_deadline) + 1;
            System::set_block_number(now);
            ensure_legacy_commitment(task, 0);
            assert_ok!(Aggregation::crank_round_shard(
                RuntimeOrigin::signed(ANYONE),
                task,
                0
            ));
        }
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::Closed
        );
        // The dead shard was released from the expectation set — the
        // barrier now waits only on shard 1.
        let active = crate::EpochActiveShards::<Test>::get(task, epoch0);
        assert!(!active.contains(&0));
        assert!(active.contains(&1));

        // Shard 1's finalize now completes the barrier (previously wedged
        // by the dead sibling) and the task epoch advances.
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch0 + 1);
    });
}

#[test]
fn timeout_without_openings_does_not_slash_a_blameless_leader() {
    // spec 45 regression: a V2.1 cohort REQUIRES the openings path, so when
    // no worker submits an opening the leader literally cannot make
    // progress — the timeout is worker-side silence, not withholding.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).expect("task").epoch;
        // A pure-V2.1 cohort (openings mandatory — legacy skip rejected).
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 1,
                shard_index: 0,
                update_root: [9u8; 32],
                vector_len: Some(4),
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        let bond_before = aggregator_bond(leader);

        // The attempt times out with zero openings: no slash, but the
        // attempt still fails and rotates (liveness preserved).
        let state = Aggregation::rounds(task, 0).expect("state");
        System::set_block_number(state.phase_deadline + 1);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(aggregator_bond(leader), bond_before);
        let retried = Aggregation::rounds(task, 0).expect("state");
        assert_eq!(retried.attempt, 2);
        assert_eq!(retried.phase, RoundPhase::Open);
        assert_ne!(retried.leader, leader);
    });
}

#[test]
fn closing_task_without_verified_work_cannot_open_a_drain_round() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        crate::EpochActiveShards::<Test>::insert(
            task,
            1,
            BoundedVec::try_from(vec![0]).expect("one shard fits"),
        );
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));

        assert!(!Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::TaskCompletionPending,
        );
        assert!(Aggregation::rounds(task, 0).is_none());
        assert_eq!(Aggregation::epoch_active_shards(task, 1).to_vec(), vec![0]);
    });
}

#[test]
fn completion_queries_use_the_request_snapshot_without_commitment_blob_reads() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        reset_commitment_read_counts();

        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));
        assert_eq!(commitment_read_counts(), (0, 1));
        assert_eq!(
            Aggregation::completion_drain_status(task),
            Some((1, true, false))
        );
        assert_eq!(
            Aggregation::completion_drain_pending_shards(task).to_vec(),
            vec![0]
        );

        assert!(Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));
        assert_eq!(
            commitment_read_counts(),
            (0, 1),
            "cached guards must not query either the full commitment provider or the shard index"
        );
    });
}

#[test]
fn carried_sibling_prevents_partial_barrier_but_does_not_wedge_completion_drain() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        ensure_legacy_commitment(task, 0);
        crate::EpochActiveShards::<Test>::insert(
            task,
            1,
            BoundedVec::try_from(vec![0, 1]).expect("two shards fit"),
        );

        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));

        // Shard 1 is only a carry-forward expectation, but it remains part of
        // the epoch barrier. Removing it here would let the creator turn a
        // two-shard epoch into a one-shard epoch by requesting shutdown.
        assert_eq!(
            Aggregation::epoch_active_shards(task, 1).to_vec(),
            vec![0, 1]
        );
        assert_eq!(
            Aggregation::completion_drain_pending_shards(task).to_vec(),
            vec![0]
        );

        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));

        // The carried sibling prevents partial epoch finality, while the
        // finite admitted frontier is drained. Rewards can now abstain on the
        // terminal infrastructure failure instead of waiting forever or
        // blaming the committed worker.
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 1);
        assert!(!Aggregation::is_epoch_round_finalized(task, 1));
        assert!(Aggregation::completion_drain_pending_shards(task).is_empty());
        assert!(!Aggregation::has_completion_work(task, 1));
        assert!(Aggregation::is_epoch_round_terminal_failure(task, 1));
        assert_noop!(
            Aggregation::crank_round_shard(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::TaskCompletionPending,
        );
    });
}

#[test]
fn closing_task_drains_one_verified_round_then_stops_cadence() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));

        // A contribution accepted before the request remains actionable even
        // though the task no longer admits new training work.
        assert!(Aggregation::has_completion_work(task, 1));
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // The same drain round retains its ordinary bounded retry path.
        for expected_attempt in 1..=3u32 {
            let state = Aggregation::rounds(task, 0).expect("drain round");
            assert_eq!(state.round_id, 1);
            assert_eq!(state.attempt, expected_attempt);
            System::set_block_number(state.phase_deadline + 1);
            ensure_legacy_commitment(task, 0);
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(ANYONE),
                task
            ));
        }

        let closed = Aggregation::rounds(task, 0).expect("closed drain round");
        assert_eq!(closed.round_id, 1);
        assert_eq!(closed.phase, RoundPhase::Closed);
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("closed outcome");
        assert_eq!(outcome.task_epoch, Some(1));
        assert!(!Aggregation::has_completion_work(task, 1));
        assert!(Aggregation::is_epoch_round_terminal_failure(task, 1));

        // Closed is terminal for the snapshotted epoch. The normal cadence
        // cannot manufacture round 2 and keep completion pending forever.
        System::set_block_number(closed.ended_at.expect("ended") + 5);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::TaskCompletionPending,
        );
        assert_eq!(Aggregation::rounds(task, 0).expect("unchanged").round_id, 1);

        // A request without its transactionally-created snapshot is unknown,
        // never drained and never a terminal-failure proof. This fail-closed
        // rule covers corrupt/pre-upgrade state until migration or reset.
        crate::CompletionDrainStatus::<Test>::remove(task);
        crate::CompletionDrainPendingShards::<Test>::remove(task);
        assert!(Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));
    });
}

#[test]
fn completion_request_keeps_an_existing_live_round_retryable() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));

        let first = Aggregation::rounds(task, 0).expect("live round");
        System::set_block_number(first.phase_deadline + 1);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let retry = Aggregation::rounds(task, 0).expect("retry");
        assert_eq!(retry.round_id, first.round_id);
        assert_eq!(retry.attempt, first.attempt + 1);
        assert_eq!(retry.phase, RoundPhase::Open);
        assert!(Aggregation::has_completion_work(task, 1));
    });
}

#[test]
fn completion_drain_freezes_every_committed_shard_before_barrier() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 1);
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));

        // The completion-request observer snapshots both already-committed
        // shards before the request extrinsic returns, so neither can
        // finalize against a stale one-shard barrier.
        let mut active = Aggregation::epoch_active_shards(task, 1).to_vec();
        active.sort_unstable();
        assert_eq!(active, vec![0, 1]);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));

        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 1);
        assert!(!Aggregation::is_epoch_round_finalized(task, 1));
        assert!(Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));

        // The sibling contribution remains drainable. Only its finalization
        // completes the frozen two-shard barrier and advances the task.
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 2);
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert!(!Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));
    });
}

#[test]
fn completion_request_after_live_round_freezes_unopened_committed_sibling() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 1);

        // Shard 0 was already live while normal cadence still admitted work;
        // shard 1 had a verified contribution but no round yet. Bootstrap
        // freezes its expectation before the creator requests completion.
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(
            Aggregation::epoch_active_shards(task, 1).to_vec(),
            vec![0, 1]
        );

        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            task
        ));
        let mut active = Aggregation::epoch_active_shards(task, 1).to_vec();
        active.sort_unstable();
        assert_eq!(active, vec![0, 1]);

        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 1);
        assert!(!Aggregation::is_epoch_round_finalized(task, 1));
        assert_eq!(
            Aggregation::completion_drain_pending_shards(task).to_vec(),
            vec![1]
        );
        assert!(Aggregation::has_completion_work(task, 1));

        // The unopened sibling remains permissionlessly drainable and alone
        // completes the frozen barrier.
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, 2);
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert!(!Aggregation::has_completion_work(task, 1));
        assert!(!Aggregation::is_epoch_round_terminal_failure(task, 1));
    });
}

// ---------------------------------------------------------------------------
// RoundContext / replay domains
// ---------------------------------------------------------------------------

#[test]
fn round_context_binds_round_attempt_shard_and_task() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        assert!(Aggregation::round_context(task, 0).is_none());
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        let ctx = Aggregation::round_context(task, 0).expect("context");
        assert_eq!(ctx.protocol_version, 1);
        assert_eq!(ctx.task_id, task);
        assert_eq!(ctx.round_id, 1);
        assert_eq!(ctx.attempt, 1);
        assert_eq!(ctx.shard_id, 0);
        assert_eq!(ctx.model_hash, [3u8; 32]);
        assert_eq!(ctx.params_id, [7u8; 32]);
        assert_eq!(ctx.verification_profile, VerificationProfile::V2Sketch);

        // Deterministic hash; shard separation. Since spec 21 the shard_id
        // selects that shard's OWN round: absent until the shard round
        // opens, then bound into the domain.
        assert_eq!(ctx.hash(), ctx.clone().hash());
        assert!(Aggregation::round_context(task, 1).is_none());
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        let ctx_shard1 = Aggregation::round_context(task, 1).expect("context");
        assert_eq!(ctx_shard1.shard_id, 1);
        assert_ne!(ctx.hash(), ctx_shard1.hash());

        // Attempt bump (retry) changes the domain: a proof for attempt 1
        // cannot be replayed into attempt 2.
        System::set_block_number(20);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let ctx_attempt2 = Aggregation::round_context(task, 0).expect("context");
        assert_eq!(ctx_attempt2.attempt, 2);
        assert_ne!(ctx.hash(), ctx_attempt2.hash());

        // Round bump changes the domain: no cross-round replay. Shard 1
        // opened a round above, so the spec-23 epoch barrier expects it
        // too — clear it before shard 0 may start its next round.
        run_round_to_finalized(task);
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        System::set_block_number(40);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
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

        ensure_legacy_commitment(task_a, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task_a
        ));
        ensure_legacy_commitment(task_b, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task_b
        ));

        // Task A stalls in Open forever; task B finalizes normally.
        run_round_to_finalized(task_b);
        assert_eq!(
            Aggregation::rounds(task_b, 0).expect("state").phase,
            RoundPhase::Finalized
        );
        assert!(Aggregation::canonical_checkpoint(task_b, 0).is_some());
        assert_eq!(
            Aggregation::rounds(task_a, 0).expect("state").phase,
            RoundPhase::Open
        );
        assert!(Aggregation::canonical_checkpoint(task_a, 0).is_none());

        // And task B's next round opens on schedule regardless of task A.
        System::set_block_number(6);
        ensure_legacy_commitment(task_b, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task_b
        ));
        assert_eq!(Aggregation::rounds(task_b, 0).expect("state").round_id, 2);
    });
}

// ---------------------------------------------------------------------------
// Settlement + retention pruning
// ---------------------------------------------------------------------------

#[test]
fn settle_requires_finalized_outcome_and_is_idempotent_rejecting() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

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
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("outcome");
        assert_eq!(outcome.phase, RoundPhase::Settled);
        assert!(outcome.settled_at.is_some());
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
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
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Round 2: finalize but do NOT settle.
        now += 5;
        System::set_block_number(now);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);

        // Retention (2 rounds) not elapsed for round 1: 1 + 2 > 2.
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::RetentionNotElapsed,
        );

        // Round 3 opens: now 1 + 2 <= 3, round 1 becomes prunable.
        now += 5;
        System::set_block_number(now);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // Unsettled Finalized rounds are not prunable even past retention.
        run_round_to_finalized(task);
        now += 5;
        System::set_block_number(now);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        )); // round 4
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 2),
            crate::Error::<Test>::RoundNotPrunable,
        );

        // The current round can never be pruned.
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 4),
            crate::Error::<Test>::RoundStillCurrent,
        );

        // Even past RetentionRounds, signed pruning must wait for
        // LossReportWindowBlocks (finalized at block 1 + 20 = 21).
        assert_noop!(
            Aggregation::prune_round(RuntimeOrigin::signed(ANYONE), task, 1),
            crate::Error::<Test>::RetentionNotElapsed,
        );
        System::set_block_number(22);

        // Settled + past retention + past loss-report window: pruned.
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert_ok!(Aggregation::prune_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert!(Aggregation::round_outcomes((task, 0, 1)).is_none());
        assert!(Aggregation::attempt_history((task, 0, 1)).is_empty());
        // The index KEY survives prune so a later reward crank still sees
        // the epoch as finalized (Codex P1). The shard entry itself is gone.
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, 1)
                .expect("epoch index survives prune")
                .into_inner(),
            vec![]
        );
        // Checkpoint pointer untouched by pruning (holds its own CID copy).
        assert!(Aggregation::canonical_checkpoint(task, 0).is_some());

        // Root may bypass retention (but not the settled/closed gate).
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            3
        ));
        assert_ok!(Aggregation::prune_round(RuntimeOrigin::root(), task, 3));
        assert!(Aggregation::round_outcomes((task, 0, 3)).is_none());
    });
}

#[test]
fn prune_preserves_only_alignment_needed_by_rewards() {
    // Codex P1: aggregation `Settled` is not reward settlement. A
    // permissionless prune past retention must leave the S5 scores so
    // `settle_epoch_rewards_batch` does not treat missing alignment as
    // neutral 10_000.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).expect("task").epoch;

        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        System::set_block_number(System::block_number() + 5);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);
        System::set_block_number(System::block_number() + 5);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            2
        ));

        // Plant after later cranks: `open_round` clears THIS epoch's shard
        // entries, so an earlier insert would not survive the setup.
        let entry: BoundedVec<(u16, u64, i32), ConstU32<64>> =
            BoundedVec::try_from(vec![(0, 7u64, 200)]).expect("one entry");
        crate::RoundAlignment::<Test>::insert(task, epoch, entry);

        // Advance past LossReportWindowBlocks (round 1 finalized at block 1 + 20).
        System::set_block_number(22);
        assert_ok!(Aggregation::prune_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(
            Aggregation::round_alignment(task, epoch).into_inner(),
            vec![(0, 7u64, 200)]
        );
        assert_eq!(
            Aggregation::worker_alignment_bps(task, epoch, &7),
            Some(200)
        );

        Aggregation::consume_round_alignment(task, epoch);
        assert!(Aggregation::round_alignment(task, epoch).is_empty());
        assert_eq!(Aggregation::worker_alignment_bps(task, epoch, &7), None);

        let second_epoch = Aggregation::round_outcomes((task, 0, 2))
            .unwrap()
            .task_epoch
            .unwrap();
        crate::RoundAlignment::<Test>::insert(
            task,
            second_epoch,
            BoundedVec::<(u16, u64, i32), ConstU32<64>>::try_from(vec![(0, 7, 200)]).unwrap(),
        );
        RetainRewardAlignment::set(false);
        assert_ok!(Aggregation::prune_round(RuntimeOrigin::root(), task, 2));
        assert!(!crate::RoundAlignment::<Test>::contains_key(
            task,
            second_epoch
        ));
    });
}

// ---------------------------------------------------------------------------
// M8 (spec 17): governance emergency pause
// ---------------------------------------------------------------------------

#[test]
fn set_paused_is_root_only_and_blocks_first_crank() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();

        // A signed origin cannot toggle the pause.
        assert_noop!(
            Aggregation::set_paused(RuntimeOrigin::signed(ANYONE), true),
            sp_runtime::DispatchError::BadOrigin,
        );
        assert!(!Aggregation::paused());

        // Root pauses the cadence.
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), true));
        assert!(Aggregation::paused());

        // Even opening Round 1 is refused while paused, and no round is created.
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::Paused,
        );
        assert!(Aggregation::rounds(task, 0).is_none());

        // Unpausing restores the cadence: the next crank opens Round 1.
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), false));
        assert!(!Aggregation::paused());
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).expect("round opened").round_id,
            1
        );
    });
}

#[test]
fn pause_freezes_cadence_but_settle_and_prune_still_drain_inflight_rounds() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();

        // Round 1: open → finalize → settle (so it is non-current once round 2
        // opens, and thus eligible for pruning).
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Round 2: open → finalize, but leave it unsettled so we can settle it
        // *after* pausing (proving settle is not gated by the pause).
        System::set_block_number(6);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        run_round_to_finalized(task);

        // Pause the cadence.
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), true));

        // The next crank would open Round 3 — refused while paused.
        System::set_block_number(11);
        assert_noop!(
            Aggregation::crank_round(RuntimeOrigin::signed(ANYONE), task),
            crate::Error::<Test>::Paused,
        );

        // settle_round still works while paused (drains the in-flight round 2).
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            2
        ));
        assert_eq!(
            Aggregation::round_outcomes((task, 0, 2))
                .expect("outcome")
                .phase,
            RoundPhase::Settled,
        );

        // prune_round still works while paused (root bypasses retention). Round 1
        // is settled and non-current, so it prunes.
        assert_ok!(Aggregation::prune_round(RuntimeOrigin::root(), task, 1));
        assert!(Aggregation::round_outcomes((task, 0, 1)).is_none());

        // Unpause: the cadence resumes and Round 3 opens.
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), false));
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).expect("round opened").round_id,
            3
        );
    });
}

// ---------------------------------------------------------------------------
// M3 (spec 12): V2.1 vector-commitment binding
// ---------------------------------------------------------------------------

use crate::{CoordinateOpeningOf, V2CommitmentInfo, binding};

/// Test-side salted coordinate Merkle tree, mirroring
/// `fl/flchain_fl/sketch.py` (the pallet only ships the verifier).
fn coordinate_leaves(values: &[i128], salts: &[Vec<u8>]) -> Vec<[u8; 32]> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            binding::hash_leaf(&binding::coordinate_leaf_payload(
                index as u64,
                *value,
                &salts[index],
            ))
        })
        .collect()
}

fn merkle_root_from_leaves(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    assert!(!level.is_empty());
    while level.len() > 1 {
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(binding::hash_node(&left, &right));
        }
        level = next;
    }
    level[0]
}

fn merkle_proof_for(values: &[i128], salts: &[Vec<u8>], index: usize) -> Vec<[u8; 32]> {
    let mut level = coordinate_leaves(values, salts);
    let mut proof = Vec::new();
    let mut position = index;
    while level.len() > 1 {
        let sibling = position ^ 1;
        let sibling = if sibling >= level.len() {
            position
        } else {
            sibling
        };
        proof.push(level[sibling]);
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(binding::hash_node(&left, &right));
        }
        position /= 2;
        level = next;
    }
    proof
}

/// The fixture sketch dimension (matches `v2_sketch_config().sketch_dim`).
/// The pallet rejects `vector_len < sketch_dim` (HIGH-1), so every committed
/// test vector must be at least this long.
const FIXTURE_SKETCH_DIM: usize = 128;

struct WorkerVector {
    values: Vec<i128>,
    salts: Vec<Vec<u8>>,
    root: [u8; 32],
}

/// Pad a short value list to `FIXTURE_SKETCH_DIM` by cycling it, so every
/// committed vector is at least as long as the task's `sketch_dim` (the
/// pallet rejects `vector_len < sketch_dim` since HIGH-1). The derived
/// coordinates cover all indices, so the per-coordinate pattern of the short
/// list is preserved exactly — tests keep their original semantics.
fn sketch_len_values(values: &[i128]) -> Vec<i128> {
    let mut out = Vec::with_capacity(FIXTURE_SKETCH_DIM);
    for i in 0..FIXTURE_SKETCH_DIM {
        out.push(values[i % values.len()]);
    }
    out
}

fn worker_vector(values: Vec<i128>, salt_seed: u8) -> WorkerVector {
    let values = sketch_len_values(&values);
    let salts: Vec<Vec<u8>> = (0..values.len())
        .map(|index| vec![salt_seed, index as u8, 0xA5, 0x5A])
        .collect();
    let root = merkle_root_from_leaves(coordinate_leaves(&values, &salts));
    WorkerVector {
        values,
        salts,
        root,
    }
}

fn info_for(worker: u64, wv: &WorkerVector) -> V2CommitmentInfo<u64> {
    V2CommitmentInfo {
        worker,
        shard_index: 0,
        update_root: wv.root,
        vector_len: Some(wv.values.len() as u32),
        payload_root: None,
        masked_payload_hash: [0u8; 32],
    }
}

/// Derive the round's opening coordinates the same way the pallet does.
fn round_coords(task_id: u64, vector_len: u64) -> Vec<binding::SignedCoordinate> {
    let state = Aggregation::rounds(task_id, 0).expect("round");
    let seed = state.seed.expect("seed finalized");
    let ctx = Aggregation::round_context(task_id, 0).expect("ctx");
    let opening_seed = binding::derive_opening_seed(&seed, &ctx.hash());
    // count = min(FIXTURE_SKETCH_DIM, vector_len); every committed test
    // vector is padded to FIXTURE_SKETCH_DIM, so this is FIXTURE_SKETCH_DIM.
    binding::derive_signed_coordinates(&opening_seed, vector_len, FIXTURE_SKETCH_DIM as u32)
        .expect("coords")
}

fn openings_for(task_id: u64, wv: &WorkerVector) -> Vec<CoordinateOpeningOf<Test>> {
    round_coords(task_id, wv.values.len() as u64)
        .iter()
        .map(|coord| crate::CoordinateOpeningData {
            value: wv.values[coord.index as usize],
            salt: BoundedVec::try_from(wv.salts[coord.index as usize].clone()).unwrap(),
            siblings: BoundedVec::try_from(merkle_proof_for(
                &wv.values,
                &wv.salts,
                coord.index as usize,
            ))
            .unwrap(),
        })
        .collect()
}

fn bounded_openings(
    openings: Vec<CoordinateOpeningOf<Test>>,
) -> BoundedVec<CoordinateOpeningOf<Test>, ConstU32<256>> {
    BoundedVec::try_from(openings).unwrap()
}

fn expected_aggregate_hash(task_id: u64, vectors: &[&WorkerVector]) -> [u8; 32] {
    let coords = round_coords(task_id, vectors[0].values.len() as u64);
    let mut total: Vec<i128> = Vec::new();
    for wv in vectors {
        let contribution: Vec<i128> = coords
            .iter()
            .map(|coord| {
                let value = wv.values[coord.index as usize];
                if coord.positive {
                    value
                } else {
                    value.wrapping_neg()
                }
            })
            .collect();
        binding::sum_sketches(&mut total, &contribution).unwrap();
    }
    binding::aggregate_sketch_hash(&total)
}

/// Drive the fixture round to `SeedFinalized` and return the leader.
fn run_to_seed_finalized(task_id: u64) -> u64 {
    ensure_legacy_commitment(task_id, 0);
    assert_ok!(Aggregation::crank_round(
        RuntimeOrigin::signed(ANYONE),
        task_id
    ));
    let leader = current_leader(task_id);
    assert_ok!(Aggregation::close_commits(
        RuntimeOrigin::signed(leader),
        task_id
    ));
    assert_ok!(Aggregation::finalize_seed(
        RuntimeOrigin::signed(leader),
        task_id
    ));
    leader
}

fn hex32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[test]
fn runtime_fingerprint_scale_vector_matches_python_codec() {
    use codec::Encode;
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../fl/tests/vectors/runtime_fingerprints.json"
    ))
    .unwrap();
    let fingerprints: Vec<[u8; 32]> = golden["fingerprints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|raw| hex32(raw.as_str().unwrap()))
        .collect();
    assert_eq!(
        fingerprints.encode(),
        hex_bytes(golden["scale_hex"].as_str().unwrap())
    );
}

/// Cross-language golden vectors: fixed inputs checked into
/// `fl/tests/vectors/v21_golden.json` (generated by
/// `fl/tests/vectors/gen_v21_golden.py`). Byte-for-byte equality of the
/// RoundContext hash, opening seed, derived coordinates, salted Merkle
/// update roots, sketch contributions and the aggregate sketch hash.
#[test]
fn v21_golden_vectors_match_python() {
    let ctx = RoundContext {
        protocol_version: 3,
        genesis_hash: [0x11; 32],
        task_id: 7,
        round_id: 3,
        attempt: 2,
        shard_id: 0,
        model_hash: [0x22; 32],
        params_id: [0x33; 32],
        verification_profile: VerificationProfile::V2Sketch,
    };
    assert_eq!(
        ctx.hash(),
        hex32("7b0425ec21cf82a3afd7eb0e86e96b5a9c4db92c1eeb55743dce40adb974c961"),
    );

    let round_seed = [0x44; 32];
    let opening_seed = binding::derive_opening_seed(&round_seed, &ctx.hash());
    assert_eq!(
        opening_seed,
        hex32("a80defe8908885c239e9aad077b344597019d3fb25b965a678a9a899ccd2a98e"),
    );

    let coords = binding::derive_signed_coordinates(&opening_seed, 8, 6).unwrap();
    let expected_coords: Vec<(u64, bool)> = vec![
        (6, false),
        (4, false),
        (3, true),
        (2, false),
        (7, false),
        (5, false),
    ];
    assert_eq!(
        coords
            .iter()
            .map(|c| (c.index, c.positive))
            .collect::<Vec<_>>(),
        expected_coords,
    );

    let golden: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fl/tests/vectors/v21_golden.json")).unwrap();

    let mut sketches: Vec<Vec<i128>> = Vec::new();
    for worker in ["worker_a", "worker_b"] {
        let entry = &golden["workers"][worker];
        let values: Vec<i128> = entry["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap() as i128)
            .collect();
        let salts: Vec<Vec<u8>> = entry["salts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hex_bytes(s.as_str().unwrap()))
            .collect();
        let root = merkle_root_from_leaves(coordinate_leaves(&values, &salts));
        assert_eq!(root, hex32(entry["update_root"].as_str().unwrap()));

        // Every golden opening's Merkle path verifies on-chain-style, and
        // every single-field tamper (value / salt / path / index) fails.
        for opening in entry["openings"].as_array().unwrap() {
            let vector_len = values.len() as u64;
            let index = opening["index"].as_u64().unwrap();
            let value = opening["value"].as_i64().unwrap() as i128;
            let salt = hex_bytes(opening["salt"].as_str().unwrap());
            let siblings: Vec<[u8; 32]> = opening["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(|node| hex32(node.as_str().unwrap()))
                .collect();
            assert!(binding::verify_coordinate_opening(
                &root, vector_len, index, value, &salt, &siblings
            ));
            assert!(!binding::verify_coordinate_opening(
                &root,
                vector_len,
                index,
                value.wrapping_add(1),
                &salt,
                &siblings
            ));
            let mut bad_salt = salt.clone();
            bad_salt[0] ^= 1;
            assert!(!binding::verify_coordinate_opening(
                &root, vector_len, index, value, &bad_salt, &siblings
            ));
            let mut bad_path = siblings.clone();
            bad_path[0][0] ^= 1;
            assert!(!binding::verify_coordinate_opening(
                &root, vector_len, index, value, &salt, &bad_path
            ));
            assert!(!binding::verify_coordinate_opening(
                &root,
                vector_len,
                index ^ 1,
                value,
                &salt,
                &siblings
            ));
        }

        let sketch: Vec<i128> = coords
            .iter()
            .map(|c| {
                let value = values[c.index as usize];
                if c.positive {
                    value
                } else {
                    value.wrapping_neg()
                }
            })
            .collect();
        let expected_sketch: Vec<i128> = entry["sketch_values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap() as i128)
            .collect();
        assert_eq!(sketch, expected_sketch);
        sketches.push(sketch);
    }

    let mut total: Vec<i128> = Vec::new();
    for sketch in &sketches {
        binding::sum_sketches(&mut total, sketch).unwrap();
    }
    assert_eq!(total, vec![-6, 6, 6, -24, 6, -72]);
    assert_eq!(
        binding::aggregate_sketch_hash(&total),
        hex32("be74a715707bde17494110d3f5442fd314f0d9b4d01916bc5f7798cf43ab0b74"),
    );
}

#[test]
fn coordinate_proof_depth_is_ceil_log2() {
    let depths: Vec<u32> = [1u64, 2, 3, 4, 5, 8, 9, 128, 129]
        .iter()
        .map(|n| binding::merkle_proof_depth(*n))
        .collect();
    assert_eq!(depths, vec![0, 1, 2, 2, 3, 3, 4, 7, 8]);
}

#[test]
fn canonical_coordinate_openings_verify_and_off_depth_proofs_fail() {
    for len in 1usize..=17 {
        let values: Vec<i128> = (0..len).map(|i| i as i128 * 7 - 50).collect();
        let salts: Vec<Vec<u8>> = (0..len).map(|i| vec![i as u8 + 1; 16]).collect();
        let root = merkle_root_from_leaves(coordinate_leaves(&values, &salts));
        let n = len as u64;
        for index in 0..len {
            let proof = merkle_proof_for(&values, &salts, index);
            assert_eq!(proof.len() as u32, binding::merkle_proof_depth(n));
            assert!(binding::verify_coordinate_opening(
                &root,
                n,
                index as u64,
                values[index],
                &salts[index],
                &proof
            ));
            let mut longer = proof.clone();
            longer.push(root);
            assert!(!binding::verify_coordinate_opening(
                &root,
                n,
                index as u64,
                values[index],
                &salts[index],
                &longer
            ));
            if !proof.is_empty() {
                assert!(!binding::verify_coordinate_opening(
                    &root,
                    n,
                    index as u64,
                    values[index],
                    &salts[index],
                    &proof[..proof.len() - 1]
                ));
            }
        }
        assert!(!binding::verify_coordinate_opening(
            &root,
            n,
            n,
            0,
            &salts[0],
            &[]
        ));
        assert!(!binding::verify_coordinate_opening(
            &root,
            0,
            0,
            values[0],
            &salts[0],
            &[]
        ));
    }
}

/// A worker-built tree that embeds index 2 at two depths under different
/// branches of one root: `root = H(leaf(2, A), H(leaf(2, B), filler))`.
/// Without the depth check both openings verify; with it at most one does
/// for any `vector_len`.
#[test]
fn same_coordinate_at_two_depths_cannot_open_two_values() {
    let salt = [0x11u8; 16];
    let leaf_a = binding::hash_leaf(&binding::coordinate_leaf_payload(2, 111, &salt));
    let leaf_b = binding::hash_leaf(&binding::coordinate_leaf_payload(2, -999, &salt));
    let filler = sp_io::hashing::sha2_256(b"filler");
    let inner = binding::hash_node(&leaf_b, &filler);
    let root = binding::hash_node(&leaf_a, &inner);
    let short_proof = [inner];
    let long_proof = [filler, leaf_a];

    // vector_len 4: depth 2, so the one-sibling proof is rejected.
    assert!(!binding::verify_coordinate_opening(
        &root,
        4,
        2,
        111,
        &salt,
        &short_proof
    ));
    assert!(binding::verify_coordinate_opening(
        &root,
        4,
        2,
        -999,
        &salt,
        &long_proof
    ));
    // vector_len 2: depth 1, but index 2 is out of range.
    assert!(!binding::verify_coordinate_opening(
        &root,
        2,
        2,
        111,
        &salt,
        &short_proof
    ));
    // vector_len 3: index 2 is the self-paired odd node.
    assert!(!binding::verify_coordinate_opening(
        &root,
        3,
        2,
        -999,
        &salt,
        &long_proof
    ));
    for vector_len in 1u64..=8 {
        let opened = [(111i128, &short_proof[..]), (-999i128, &long_proof[..])]
            .iter()
            .filter(|(value, proof)| {
                binding::verify_coordinate_opening(&root, vector_len, 2, *value, &salt, proof)
            })
            .count();
        assert!(
            opened <= 1,
            "vector_len {vector_len} opened {opened} values"
        );
    }
}

#[test]
fn v21_openings_flow_verifies_and_reports_status() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv1 = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        let wv2 = worker_vector(vec![7, 8, -9, 10, -11, 12, 13, -14], 2);
        register_v2_commitment(task, epoch, info_for(1, &wv1));
        register_v2_commitment(task, epoch, info_for(2, &wv2));

        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv1)),
        ));
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(2),
            task,
            bounded_openings(openings_for(task, &wv2)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![],
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.phase, RoundPhase::OpeningsVerified);
        assert_eq!(
            Aggregation::round_participants(task, 0).unwrap().to_vec(),
            vec![1, 2],
        );

        let sketch_hash = expected_aggregate_hash(task, &[&wv1, &wv2]);
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            sketch_hash,
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Attesting
        );
        // Proposing is not final: the rewards latch must not be written yet.
        assert!(sketch_verified_log().is_empty());
        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        // Verified is reported only for the attempt that actually finalized.
        assert_eq!(
            sketch_verified_log(),
            vec![(task, epoch, 1), (task, epoch, 2)]
        );
    });
}

#[test]
fn v21_submit_openings_rejects_tampering() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &wv));
        run_to_seed_finalized(task);
        let valid = openings_for(task, &wv);

        // Wrong value.
        let mut tampered = valid.clone();
        tampered[0].value = tampered[0].value.wrapping_add(1);
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(1),
                task,
                bounded_openings(tampered)
            ),
            crate::Error::<Test>::OpeningProofInvalid,
        );

        // Wrong salt.
        let mut tampered = valid.clone();
        let mut salt = tampered[0].salt.to_vec();
        salt[0] ^= 0xFF;
        tampered[0].salt = BoundedVec::try_from(salt).unwrap();
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(1),
                task,
                bounded_openings(tampered)
            ),
            crate::Error::<Test>::OpeningProofInvalid,
        );

        // Wrong Merkle path.
        let mut tampered = valid.clone();
        let mut siblings = tampered[0].siblings.to_vec();
        siblings[0][0] ^= 1;
        tampered[0].siblings = BoundedVec::try_from(siblings).unwrap();
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(1),
                task,
                bounded_openings(tampered)
            ),
            crate::Error::<Test>::OpeningProofInvalid,
        );

        // Openings for the wrong coordinates (order swapped: each entry now
        // opens another derived index; leaves embed the index, so the paths
        // cannot verify).
        let mut swapped = valid.clone();
        swapped.swap(0, 1);
        assert_noop!(
            Aggregation::submit_openings(RuntimeOrigin::signed(1), task, bounded_openings(swapped)),
            crate::Error::<Test>::OpeningProofInvalid,
        );

        // Wrong opening count.
        let mut short = valid.clone();
        short.pop();
        assert_noop!(
            Aggregation::submit_openings(RuntimeOrigin::signed(1), task, bounded_openings(short)),
            crate::Error::<Test>::OpeningCountMismatch,
        );

        // Wrong root: a second worker whose registered commitment root does
        // not match the vector it opens.
        let other = worker_vector(vec![1, 2, 3, 4, 5, 6, 7, 9], 3);
        register_v2_commitment(
            task,
            epoch,
            V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0xAB; 32], // not `other.root`
                vector_len: Some(other.values.len() as u32),
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(2),
                task,
                bounded_openings(openings_for(task, &other))
            ),
            crate::Error::<Test>::OpeningProofInvalid,
        );

        // The valid set still verifies after all the rejections.
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(valid),
        ));
    });
}

#[test]
fn v21_opening_value_out_of_range_rejected() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        // max_l2_norm_quantized = 10 * 2^24; commit values beyond it. The
        // Merkle proofs verify (the worker really committed these values)
        // but the quantization-range gate rejects the opening.
        let huge = 20i128 * (1i128 << 24);
        let wv = worker_vector(vec![huge; 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &wv));
        run_to_seed_finalized(task);
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(1),
                task,
                bounded_openings(openings_for(task, &wv))
            ),
            crate::Error::<Test>::OpeningValueOutOfRange,
        );
    });
}

#[test]
fn v21_duplicate_and_non_participant_openings_rejected() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &wv));
        run_to_seed_finalized(task);

        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv)),
        ));
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(1),
                task,
                bounded_openings(openings_for(task, &wv))
            ),
            crate::Error::<Test>::DuplicateOpening,
        );
        // No verified commitment for account 3 in this epoch.
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(3),
                task,
                bounded_openings(openings_for(task, &wv))
            ),
            crate::Error::<Test>::NotRoundParticipant,
        );
    });
}

#[test]
fn v21_close_openings_enforces_participant_coverage() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv1 = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        let wv2 = worker_vector(vec![7, 8, -9, 10, -11, 12, 13, -14], 2);
        register_v2_commitment(task, epoch, info_for(1, &wv1));
        register_v2_commitment(task, epoch, info_for(2, &wv2));
        let leader = run_to_seed_finalized(task);

        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv1)),
        ));

        // Worker 2 never opened: it must be dropped explicitly.
        assert_noop!(
            Aggregation::close_openings(RuntimeOrigin::signed(leader), task, vec![]),
            crate::Error::<Test>::MissingOpening,
        );
        // A worker WITH a verified opening cannot be censored out.
        assert_noop!(
            Aggregation::close_openings(RuntimeOrigin::signed(leader), task, vec![1]),
            crate::Error::<Test>::CannotDropOpened,
        );
        // Dropped accounts must be participants.
        assert_noop!(
            Aggregation::close_openings(RuntimeOrigin::signed(leader), task, vec![9]),
            crate::Error::<Test>::UnknownDroppedWorker,
        );
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![2],
        ));
        assert_eq!(
            Aggregation::round_participants(task, 0).unwrap().to_vec(),
            vec![1],
        );

        // The sketch sum covers only the surviving participant.
        let sketch_hash = expected_aggregate_hash(task, &[&wv1]);
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            sketch_hash,
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        assert!(sketch_verified_log().is_empty());
    });
}

#[test]
fn v21_propose_requires_openings_when_all_participants_are_v21() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &wv));
        let leader = run_to_seed_finalized(task);

        // All commitments carry V2.1 metadata: the legacy SeedFinalized
        // skip is rejected — the openings pipeline is mandatory.
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(leader),
                task,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy-checkpoint".to_vec(),
                [4u8; 32],
            ),
            crate::Error::<Test>::OpeningsRequired,
        );
    });
}

#[test]
fn v21_legacy_v20_round_skips_openings() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        // Legacy V2.0 commitment: no vector metadata.
        register_v2_commitment(
            task,
            epoch,
            V2CommitmentInfo {
                worker: 1,
                shard_index: 0,
                update_root: [0xCD; 32],
                vector_len: None,
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
        let leader = run_to_seed_finalized(task);

        // On-chain openings are impossible for V2.0 commitments.
        assert_noop!(
            Aggregation::submit_openings(RuntimeOrigin::signed(1), task, bounded_openings(vec![])),
            crate::Error::<Test>::LegacyCommitment,
        );
        assert_noop!(
            Aggregation::close_openings(RuntimeOrigin::signed(leader), task, vec![]),
            crate::Error::<Test>::LegacyCommitment,
        );
        // The legacy path proposes straight from SeedFinalized; sketch
        // status stays with the bonded-aggregator extrinsic (deprecated).
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        assert!(sketch_verified_log().is_empty());
    });
}

#[test]
fn v21_sketch_mismatch_challenges_attempt_and_recovers() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &wv));
        let leader = run_to_seed_finalized(task);

        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![],
        ));

        // A wrong aggregate sketch hash is objective on-chain evidence: the
        // extrinsic succeeds but the attempt is archived as Challenged and
        // the round retries with a rotated leader.
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [9u8; 32], // wrong
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.round_id, 1);
        assert_eq!(state.attempt, 2);
        assert_eq!(state.phase, RoundPhase::Open);
        let history = Aggregation::attempt_history((task, 0, 1));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].final_phase, RoundPhase::Challenged);
        assert_eq!(history[0].reached_phase, RoundPhase::OpeningsVerified);
        // No sketch status was reported for the challenged attempt.
        assert!(sketch_verified_log().is_empty());
        // The challenged attempt's openings were cleared with the retry.
        assert!(Aggregation::round_participants(task, 0).is_none());
        assert!(Aggregation::round_openings((task, 0, 1)).is_none());

        // Recovery: the new attempt reruns the full pipeline with a fresh
        // seed and fresh openings.
        let leader2 = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader2),
            task
        ));
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader2),
            task
        ));
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader2),
            task,
            vec![],
        ));
        let sketch_hash = expected_aggregate_hash(task, &[&wv]);
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader2),
            task,
            [1u8; 32],
            [2u8; 32],
            sketch_hash,
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Attesting
        );
        assert!(sketch_verified_log().is_empty());
    });
}

// ---------------------------------------------------------------------------
// M4: attestation quorum, challenges & slashing
// ---------------------------------------------------------------------------

/// Drive the current attempt from `Open` to `Attesting` (legacy V2.0 skip:
/// no verified commitments registered) and return (leader, proposal_hash).
fn run_round_to_attesting(task_id: u64) -> (u64, [u8; 32]) {
    ensure_legacy_commitment(task_id, 0);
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
    let state = Aggregation::rounds(task_id, 0).expect("state");
    let hash = Aggregation::proposal_binding_hash(task_id, 0, &state).expect("proposal hash");
    (leader, hash)
}

fn aggregator_bond(who: u64) -> u128 {
    pallet_task_registry::AggregatorBonds::<Test>::get(who).unwrap_or(0)
}

fn aggregator_listed(who: u64) -> bool {
    pallet_task_registry::AggregatorList::<Test>::get().contains(&who)
}

#[test]
fn attest_quorum_approve_finalizes_round() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, hash) = run_round_to_attesting(task);

        // 1 of 3 approvals: below ceil(2*3/3) = 2, still Attesting.
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            hash,
            true
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Attesting
        );

        // Second approval reaches quorum -> Finalized with the full
        // finalize_unattested effect set.
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(102),
            task,
            hash,
            true
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.phase, RoundPhase::Finalized);
        let (round_id, cid) = Aggregation::canonical_checkpoint(task, 0).expect("checkpoint");
        assert_eq!(round_id, 1);
        assert_eq!(cid.to_vec(), b"bafy-checkpoint".to_vec());
        // Task epoch advanced (was 1), and the epoch->round gate is set.
        assert_eq!(TaskRegistry::tasks(task).unwrap().epoch, 2);
        assert!(Aggregation::is_epoch_round_finalized(task, 1));
        // Votes are cleaned on resolution.
        assert!(Aggregation::attestation_votes(task, 0).is_empty());
        // No slash occurred.
        assert_eq!(aggregator_bond(AGG_A), 5_000);
        assert_eq!(aggregator_bond(AGG_B), 5_000);
    });
}

#[test]
fn attest_quorum_reject_challenges_slashes_and_evicts_leader() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, hash) = run_round_to_attesting(task);

        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            hash,
            false
        ));
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(103),
            task,
            hash,
            false
        ));

        // The attempt is archived as Challenged and a new attempt opened
        // with a rotated leader.
        let history = Aggregation::attempt_history((task, 0, 1));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].final_phase, RoundPhase::Challenged);
        assert_eq!(history[0].reached_phase, RoundPhase::Attesting);
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.attempt, 2);
        assert_eq!(state.phase, RoundPhase::Open);
        assert_eq!(state.leader, other_aggregator(leader));

        // Wrong-aggregate tier: 30% of the 5_000 bond, and eviction.
        assert_eq!(aggregator_bond(leader), 3_500);
        assert!(!aggregator_listed(leader));
        assert!(aggregator_listed(other_aggregator(leader)));
        assert!(Aggregation::attestation_votes(task, 0).is_empty());
    });
}

#[test]
fn attestation_deadline_without_quorum_challenges_with_withholding_slash() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, hash) = run_round_to_attesting(task);

        // One lonely approval: no quorum.
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            hash,
            true
        ));

        // Attesting deadline passes -> crank archives the attempt as
        // Challenged (not TimedOut) with the small withholding slash.
        System::set_block_number(60);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let history = Aggregation::attempt_history((task, 0, 1));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].final_phase, RoundPhase::Challenged);
        assert_eq!(history[0].reached_phase, RoundPhase::Attesting);
        // 2% of 5_000 = 100.
        assert_eq!(aggregator_bond(leader), 4_900);
        // Withholding does not evict.
        assert!(aggregator_listed(leader));
        // Votes cleared for the new attempt.
        assert!(Aggregation::attestation_votes(task, 0).is_empty());
    });
}

#[test]
fn attest_rejects_non_member_duplicate_and_wrong_hash() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, hash) = run_round_to_attesting(task);

        assert_noop!(
            Aggregation::attest_round(RuntimeOrigin::signed(ANYONE), task, hash, true),
            crate::Error::<Test>::NotCommitteeMember,
        );
        assert_noop!(
            Aggregation::attest_round(RuntimeOrigin::signed(101), task, [9u8; 32], true),
            crate::Error::<Test>::ProposalHashMismatch,
        );
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            hash,
            true
        ));
        assert_noop!(
            Aggregation::attest_round(RuntimeOrigin::signed(101), task, hash, false),
            crate::Error::<Test>::DuplicateAttestation,
        );
    });
}

#[test]
fn attest_vote_bound_to_proposal_is_invalid_after_rotation() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, old_hash) = run_round_to_attesting(task);

        // The attempt times out; a new attempt reproposes an identical
        // payload — but the RoundContext (attempt) changed, so the old
        // proposal hash no longer verifies.
        System::set_block_number(60);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader2, new_hash) = run_round_to_attesting(task);
        assert_ne!(old_hash, new_hash);
        assert_noop!(
            Aggregation::attest_round(RuntimeOrigin::signed(101), task, old_hash, true),
            crate::Error::<Test>::ProposalHashMismatch,
        );
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            new_hash,
            true
        ));
    });
}

#[test]
fn attest_round_requires_attesting_phase() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_noop!(
            Aggregation::attest_round(RuntimeOrigin::signed(101), task, [0u8; 32], true),
            crate::Error::<Test>::PhaseMismatch,
        );
    });
}

#[test]
fn conflicting_proposal_challenge_slashes_and_evicts() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, stored_hash) = run_round_to_attesting(task);

        let alternative = [0xABu8; 32];
        assert_ne!(alternative, stored_hash);

        // A signature by someone other than the leader is rejected.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash: alternative,
                    signature: mock_signature(other_aggregator(leader), &alternative),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        // "Alternative" equal to the stored proposal is not a conflict.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash: stored_hash,
                    signature: mock_signature(leader, &stored_hash),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // A signature over the RAW alternative hash is no longer evidence:
        // the digest must be bound to this attempt's RoundContext (spec 45),
        // so everyday receipt signatures cannot be replayed as equivocation.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash: alternative,
                    signature: mock_signature(leader, &alternative),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // Valid leader-signed conflicting proposal: 30% slash + eviction,
        // and the live Attesting attempt is archived as Challenged.
        let ctx_hash = Aggregation::round_context(task, 0).unwrap().hash();
        let evidence_digest = Aggregation::conflict_evidence_digest(&ctx_hash, &alternative);
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            crate::RoundChallengeEvidence::ConflictingProposal {
                alternative_proposal_hash: alternative,
                signature: mock_signature(leader, &evidence_digest),
            },
        ));
        assert_eq!(aggregator_bond(leader), 3_500);
        assert!(!aggregator_listed(leader));
        let history = Aggregation::attempt_history((task, 0, 1));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].final_phase, RoundPhase::Challenged);
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.attempt, 2);
        assert_eq!(state.phase, RoundPhase::Open);
    });
}

#[test]
fn conflicting_proposal_challenge_is_single_shot_per_attempt() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        // Finalize first (dev bridge), so the challenge does not retire the
        // attempt and a second claim would target the same (round, attempt).
        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        let alternative = [0xCDu8; 32];
        let ctx_hash = Aggregation::round_context(task, 0).unwrap().hash();
        let evidence_digest = Aggregation::conflict_evidence_digest(&ctx_hash, &alternative);
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            crate::RoundChallengeEvidence::ConflictingProposal {
                alternative_proposal_hash: alternative,
                signature: mock_signature(leader, &evidence_digest),
            },
        ));
        assert_eq!(aggregator_bond(leader), 3_500);

        // A second signed alternative cannot slash the same attempt again.
        let another = [0xEFu8; 32];
        let another_digest = Aggregation::conflict_evidence_digest(&ctx_hash, &another);
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::ConflictingProposal {
                    alternative_proposal_hash: another,
                    signature: mock_signature(leader, &another_digest),
                },
            ),
            crate::Error::<Test>::ChallengeAlreadyClaimed,
        );
        assert_eq!(aggregator_bond(leader), 3_500);
    });
}

#[test]
fn omission_challenge_verifies_receipt_and_slashes() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        let state = Aggregation::rounds(task, 0).unwrap();

        // Freeze a participant set that omits worker 2 (worker 1 included).
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );

        let payload_hash = [0x11u8; 32];
        let digest = Aggregation::receipt_digest(
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            0,
            &payload_hash,
        );

        // Unknown scope byte.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 2,
                    scope: 7,
                    index: 0,
                    payload_hash,
                    signature: mock_signature(leader, &digest),
                },
            ),
            crate::Error::<Test>::InvalidReceiptScope,
        );
        // A worker inside the participant set was not omitted.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 1,
                    scope: crate::RECEIPT_SCOPE_CHUNK,
                    index: 0,
                    payload_hash,
                    signature: mock_signature(leader, &digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        // Receipt signed by a non-leader is rejected.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 2,
                    scope: crate::RECEIPT_SCOPE_CHUNK,
                    index: 0,
                    payload_hash,
                    signature: mock_signature(other_aggregator(leader), &digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // Valid leader-signed receipt for an omitted worker: 20% slash,
        // no eviction.
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            crate::RoundChallengeEvidence::SelectiveOmission {
                worker: 2,
                scope: crate::RECEIPT_SCOPE_CHUNK,
                index: 0,
                payload_hash,
                signature: mock_signature(leader, &digest),
            },
        ));
        assert_eq!(aggregator_bond(leader), 4_000);
        assert!(aggregator_listed(leader));

        // Double-jeopardy guard: the same omission cannot slash twice.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 2,
                    scope: crate::RECEIPT_SCOPE_CHUNK,
                    index: 0,
                    payload_hash,
                    signature: mock_signature(leader, &digest),
                },
            ),
            crate::Error::<Test>::ChallengeAlreadyClaimed,
        );
        assert_eq!(aggregator_bond(leader), 4_000);
    });
}

#[test]
fn omission_v3_challenge_binds_root_chunk_version_and_round_context() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let protocol_version = 1u32;
        let payload_root = [0x22u8; 32];
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0x11; 32],
                vector_len: None,
                payload_root: Some(payload_root),
                masked_payload_hash: [0x33; 32],
            },
        );
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        let state = Aggregation::rounds(task, 0).unwrap();

        // Worker 2 has a leader-signed chunk receipt but is absent from the
        // frozen participant set. Worker 1 is included and cannot claim.
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        let chunk_index = 7u32;
        let chunk_hash = [0x33u8; 32];
        let digest = Aggregation::receipt_digest_v3(
            protocol_version,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            chunk_index,
            &chunk_hash,
        );
        let evidence = |version, root, index, hash, signature| {
            crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                worker: 2u64,
                protocol_version: version,
                payload_root: root,
                chunk_index: index,
                chunk_hash: hash,
                signature,
            }
        };
        let signature = mock_signature(leader, &digest);

        // Even a leader-valid receipt for an arbitrary root is not evidence
        // unless that root is the omitted worker's unique on-chain
        // commitment.
        let mut changed_root = payload_root;
        changed_root[0] ^= 1;
        let changed_root_digest = Aggregation::receipt_digest_v3(
            protocol_version,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &changed_root,
            chunk_index,
            &chunk_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    protocol_version,
                    changed_root,
                    chunk_index,
                    chunk_hash,
                    mock_signature(leader, &changed_root_digest)
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    protocol_version,
                    payload_root,
                    chunk_index + 1,
                    chunk_hash,
                    signature
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        let mut changed_hash = chunk_hash;
        changed_hash[0] ^= 1;
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    protocol_version,
                    payload_root,
                    chunk_index,
                    changed_hash,
                    signature
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    protocol_version + 1,
                    payload_root,
                    chunk_index,
                    chunk_hash,
                    signature
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // A signature from another leader or another round context cannot be
        // replayed into the current (task, shard, round, attempt).
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    protocol_version,
                    payload_root,
                    chunk_index,
                    chunk_hash,
                    mock_signature(other_aggregator(leader), &digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        for stale_digest in [
            Aggregation::receipt_digest_v3(
                protocol_version,
                &2u64,
                task,
                0,
                state.round_id + 1,
                state.attempt,
                crate::RECEIPT_SCOPE_CHUNK,
                &payload_root,
                chunk_index,
                &chunk_hash,
            ),
            Aggregation::receipt_digest_v3(
                protocol_version,
                &2u64,
                task,
                0,
                state.round_id,
                state.attempt + 1,
                crate::RECEIPT_SCOPE_CHUNK,
                &payload_root,
                chunk_index,
                &chunk_hash,
            ),
            Aggregation::receipt_digest_v3(
                protocol_version,
                &2u64,
                task,
                1,
                state.round_id,
                state.attempt,
                crate::RECEIPT_SCOPE_CHUNK,
                &payload_root,
                chunk_index,
                &chunk_hash,
            ),
        ] {
            assert_noop!(
                Aggregation::submit_round_challenge(
                    RuntimeOrigin::signed(ANYONE),
                    task,
                    evidence(
                        protocol_version,
                        payload_root,
                        chunk_index,
                        chunk_hash,
                        mock_signature(leader, &stale_digest),
                    ),
                ),
                crate::Error::<Test>::ChallengeInvalid,
            );
        }

        let included_digest = Aggregation::receipt_digest_v3(
            protocol_version,
            &1u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            chunk_index,
            &chunk_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                    worker: 1,
                    protocol_version,
                    payload_root,
                    chunk_index,
                    chunk_hash,
                    signature: mock_signature(leader, &included_digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // The exact V3 evidence takes the existing omission slash path.
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            evidence(
                protocol_version,
                payload_root,
                chunk_index,
                chunk_hash,
                signature
            ),
        ));
        assert_eq!(aggregator_bond(leader), 4_000);
        assert!(aggregator_listed(leader));

        // V2 and V3 share the same per-worker/attempt double-jeopardy guard.
        let historical_hash = [0x44u8; 32];
        let historical_digest = Aggregation::receipt_digest(
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            chunk_index,
            &historical_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 2,
                    scope: crate::RECEIPT_SCOPE_CHUNK,
                    index: chunk_index,
                    payload_hash: historical_hash,
                    signature: mock_signature(leader, &historical_digest),
                },
            ),
            crate::Error::<Test>::ChallengeAlreadyClaimed,
        );
    });
}

#[test]
fn omission_v3_rejects_missing_legacy_payload_root() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0x11; 32],
                vector_len: None,
                payload_root: None,
                masked_payload_hash: [0x33; 32],
            },
        );
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        let state = Aggregation::rounds(task, 0).unwrap();
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        let claimed_root = [0x22u8; 32];
        let chunk_hash = [0x33u8; 32];
        let digest = Aggregation::receipt_digest_v3(
            1,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &claimed_root,
            7,
            &chunk_hash,
        );

        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                    worker: 2,
                    protocol_version: 1,
                    payload_root: claimed_root,
                    chunk_index: 7,
                    chunk_hash,
                    signature: mock_signature(leader, &digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        assert_eq!(aggregator_bond(leader), 5_000);
    });
}

#[test]
fn omission_v3_finalized_round_uses_archived_task_epoch() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let committed_epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let payload_root = [0x22u8; 32];
        register_v2_commitment(
            task,
            committed_epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0x11; 32],
                vector_len: None,
                payload_root: Some(payload_root),
                masked_payload_hash: [0x33; 32],
            },
        );
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        assert_ok!(Aggregation::finalize_unattested(
            RuntimeOrigin::signed(ANYONE),
            task,
        ));

        let state = Aggregation::rounds(task, 0).unwrap();
        let outcome = Aggregation::round_outcomes((task, 0, state.round_id)).unwrap();
        assert_eq!(state.phase, RoundPhase::Finalized);
        assert_eq!(outcome.task_epoch, Some(committed_epoch));
        assert_eq!(
            TaskRegistry::tasks(task).unwrap().epoch,
            committed_epoch + 1,
            "single-shard finalization must reproduce the epoch-advance boundary",
        );

        let chunk_hash = [0x33u8; 32];
        let digest = Aggregation::receipt_digest_v3(
            1,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            7,
            &chunk_hash,
        );
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                worker: 2,
                protocol_version: 1,
                payload_root,
                chunk_index: 7,
                chunk_hash,
                signature: mock_signature(leader, &digest),
            },
        ));
        assert_eq!(aggregator_bond(leader), 4_000);
    });
}

#[test]
fn omission_v3_rejects_ambiguous_commitment_bindings() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let payload_root = [0x22u8; 32];
        for update_root in [[0x11; 32], [0x12; 32]] {
            register_v2_commitment(
                task,
                epoch,
                crate::V2CommitmentInfo {
                    worker: 2,
                    shard_index: 0,
                    update_root,
                    vector_len: None,
                    payload_root: Some(payload_root),
                    masked_payload_hash: [0x33; 32],
                },
            );
        }
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (leader, _hash) = run_round_to_attesting(task);
        let state = Aggregation::rounds(task, 0).unwrap();
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        let chunk_hash = [0x33u8; 32];
        let digest = Aggregation::receipt_digest_v3(
            1,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            7,
            &chunk_hash,
        );

        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                    worker: 2,
                    protocol_version: 1,
                    payload_root,
                    chunk_index: 7,
                    chunk_hash,
                    signature: mock_signature(leader, &digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );
        assert_eq!(aggregator_bond(leader), 5_000);
    });
}

#[test]
fn protocol_6_omission_requires_complete_payload_sentinel_and_exact_opening() {
    assert_completion_omission_semantics(6);
}

#[test]
fn protocol_7_keeps_protocol_6_completion_semantics() {
    // Protocol 7 changes only the PoTT audit reveal; the V3 omission
    // evidence keeps exactly the protocol-6 meaning.
    assert_completion_omission_semantics(7);
}

#[test]
fn protocol_8_keeps_protocol_6_completion_semantics() {
    // Protocol 8 (PoTT v4, ADR 0052) also changes only the audit reveal.
    assert_completion_omission_semantics(8);
}

fn assert_completion_omission_semantics(version: u32) {
    new_test_ext().execute_with(|| {
        FlProtocolVersionForTest::set(version);
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let payload_root = [0x22u8; 32];
        let masked_payload_hash = [0x33u8; 32];
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0x11; 32],
                vector_len: Some(FIXTURE_SKETCH_DIM as u32),
                payload_root: Some(payload_root),
                masked_payload_hash,
            },
        );
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        let leader = state.leader;
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );

        // Protocol 6 never accepts the historical unversioned receipt, even
        // when its signature and omitted-worker predicate are otherwise valid.
        let legacy_digest = Aggregation::receipt_digest(
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_OPENING,
            0,
            &masked_payload_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                crate::RoundChallengeEvidence::SelectiveOmission {
                    worker: 2,
                    scope: crate::RECEIPT_SCOPE_OPENING,
                    index: 0,
                    payload_hash: masked_payload_hash,
                    signature: mock_signature(leader, &legacy_digest),
                },
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        let evidence = |index: u32, hash: [u8; 32], signature: [u8; 64]| {
            crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                worker: 2,
                protocol_version: version,
                payload_root,
                chunk_index: index,
                chunk_hash: hash,
                signature,
            }
        };
        let completion_digest = Aggregation::receipt_digest_v3(
            version,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            crate::RECEIPT_V6_COMPLETION_INDEX,
            &masked_payload_hash,
        );

        // A correctly signed individual chunk is not completion evidence.
        let chunk_index = 0;
        let chunk_digest = Aggregation::receipt_digest_v3(
            version,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            chunk_index,
            &masked_payload_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    chunk_index,
                    masked_payload_hash,
                    mock_signature(leader, &chunk_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // The sentinel must carry the commitment's full ordered payload hash.
        let wrong_full_hash = [0x44u8; 32];
        let wrong_hash_digest = Aggregation::receipt_digest_v3(
            version,
            &2u64,
            task,
            0,
            state.round_id,
            state.attempt,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            crate::RECEIPT_V6_COMPLETION_INDEX,
            &wrong_full_hash,
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    crate::RECEIPT_V6_COMPLETION_INDEX,
                    wrong_full_hash,
                    mock_signature(leader, &wrong_hash_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // Even exact off-chain completion evidence cannot slash when the
        // worker withheld its worker-signed on-chain opening.
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    crate::RECEIPT_V6_COMPLETION_INDEX,
                    masked_payload_hash,
                    mock_signature(leader, &completion_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // A stale opening from another attempt is not authorization for the
        // current receipt either.
        crate::pallet::RoundOpenings::<Test>::insert(
            (task, 0, 2),
            crate::OpeningRecordOf::<Test> {
                round_id: state.round_id,
                attempt: state.attempt + 1,
                shard_index: 0,
                vector_len: FIXTURE_SKETCH_DIM as u32,
                sketch: Default::default(),
            },
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    crate::RECEIPT_V6_COMPLETION_INDEX,
                    masked_payload_hash,
                    mock_signature(leader, &completion_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // The on-chain opening must also describe the same complete vector
        // whose hash was committed; merely matching the attempt is not
        // sufficient evidence that the full committed payload was opened.
        crate::pallet::RoundOpenings::<Test>::insert(
            (task, 0, 2),
            crate::OpeningRecordOf::<Test> {
                round_id: state.round_id,
                attempt: state.attempt,
                shard_index: 0,
                vector_len: FIXTURE_SKETCH_DIM as u32 - 1,
                sketch: Default::default(),
            },
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    crate::RECEIPT_V6_COMPLETION_INDEX,
                    masked_payload_hash,
                    mock_signature(leader, &completion_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        crate::pallet::RoundOpenings::<Test>::insert(
            (task, 0, 2),
            crate::OpeningRecordOf::<Test> {
                round_id: state.round_id,
                attempt: state.attempt,
                shard_index: 0,
                vector_len: FIXTURE_SKETCH_DIM as u32,
                sketch: Default::default(),
            },
        );
        // An included opener cannot claim omission.
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64, 2u64]).unwrap(),
        );
        assert_noop!(
            Aggregation::submit_round_challenge(
                RuntimeOrigin::signed(ANYONE),
                task,
                evidence(
                    crate::RECEIPT_V6_COMPLETION_INDEX,
                    masked_payload_hash,
                    mock_signature(leader, &completion_digest),
                ),
            ),
            crate::Error::<Test>::ChallengeInvalid,
        );

        // The positive case deliberately constructs the inconsistent state
        // that the public close_openings path prevents: an exact opener absent
        // from the frozen participant set. Only that state can slash.
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        assert_ok!(Aggregation::submit_round_challenge(
            RuntimeOrigin::signed(ANYONE),
            task,
            evidence(
                crate::RECEIPT_V6_COMPLETION_INDEX,
                masked_payload_hash,
                mock_signature(leader, &completion_digest),
            ),
        ));
        assert_eq!(aggregator_bond(leader), 4_000);
    });
}

#[test]
fn protocol_14_keeps_protocol_6_completion_semantics() {
    // Protocol 14 unblocks SelectiveOmissionV3 at current FL_PROTOCOL_VERSION
    // while keeping the protocol-6+ full-payload completion-receipt semantics.
    assert_completion_omission_semantics(14);
}

#[test]
fn stale_or_mismatched_protocol_version_rejected_for_selective_omission_v3() {
    new_test_ext().execute_with(|| {
        FlProtocolVersionForTest::set(14);
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let payload_root = [0x22u8; 32];
        let masked_payload_hash = [0x33u8; 32];
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [0x11; 32],
                vector_len: Some(FIXTURE_SKETCH_DIM as u32),
                payload_root: Some(payload_root),
                masked_payload_hash,
            },
        );
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        crate::pallet::RoundOpenings::<Test>::insert(
            (task, 0, 2),
            crate::OpeningRecordOf::<Test> {
                round_id: state.round_id,
                attempt: state.attempt,
                shard_index: 0,
                vector_len: FIXTURE_SKETCH_DIM as u32,
                sketch: Default::default(),
            },
        );
        crate::pallet::RoundParticipants::<Test>::insert(
            task,
            0,
            BoundedVec::<u64, ConstU32<8>>::try_from(vec![1u64]).unwrap(),
        );
        for wrong_version in [6u32, 8, 13, 15] {
            let digest = Aggregation::receipt_digest_v3(
                wrong_version,
                &2u64,
                task,
                0,
                state.round_id,
                state.attempt,
                crate::RECEIPT_SCOPE_CHUNK,
                &payload_root,
                crate::RECEIPT_V6_COMPLETION_INDEX,
                &masked_payload_hash,
            );
            assert_noop!(
                Aggregation::submit_round_challenge(
                    RuntimeOrigin::signed(ANYONE),
                    task,
                    crate::RoundChallengeEvidence::SelectiveOmissionV3 {
                        worker: 2,
                        protocol_version: wrong_version,
                        payload_root,
                        chunk_index: crate::RECEIPT_V6_COMPLETION_INDEX,
                        chunk_hash: masked_payload_hash,
                        signature: mock_signature(state.leader, &digest),
                    },
                ),
                crate::Error::<Test>::ChallengeInvalid,
            );
        }
        assert_eq!(aggregator_bond(state.leader), 5_000);
    });
}

#[test]
fn withholding_slash_accumulates_per_timeout() {
    new_test_ext().execute_with(|| {
        // Bespoke fixture with a SINGLE bonded aggregator so every rotated
        // attempt lands on the same leader and the 2% slashes accumulate.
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
        let task = TaskRegistry::next_task_id() - 1;
        assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), task));
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(AGG_A),
            None
        ));

        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(aggregator_bond(AGG_A), 5_000);

        // Two consecutive timeouts: 2% of the REMAINING bond each time.
        System::set_block_number(20);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(aggregator_bond(AGG_A), 4_900);
        System::set_block_number(40);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(aggregator_bond(AGG_A), 4_802);
        // Withholding never evicts.
        assert!(aggregator_listed(AGG_A));
    });
}

#[test]
fn m4_digest_layouts_match_python_golden_vectors() {
    // Locks the documented byte layouts of the M4 digests to the Python
    // twins (fl/flchain_fl/receipts.py; golden hex from
    // fl/tests/test_receipts.py). The pallet functions are generic over
    // AccountId (SCALE-encoded), so the AccountId32 case is reconstructed
    // manually here with the same layout the pallet uses, plus an equality
    // check tying the pallet fn itself to that layout for the mock account
    // type.
    use codec::Encode;
    use sp_io::hashing::blake2_256;

    // --- receipt digest (V2 layout: shard_index after task_id, spec 21) ---
    let worker32: [u8; 32] = core::array::from_fn(|i| i as u8);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(crate::RECEIPT_DOMAIN);
    preimage.extend_from_slice(&worker32); // AccountId32.encode() == raw bytes
    preimage.extend_from_slice(&7u64.encode());
    preimage.extend_from_slice(&1u16.encode()); // shard_index
    preimage.extend_from_slice(&3u32.encode());
    preimage.extend_from_slice(&2u32.encode());
    preimage.push(crate::RECEIPT_SCOPE_CHUNK);
    preimage.extend_from_slice(&5u32.encode());
    preimage.extend_from_slice(&[0xAAu8; 32]);
    assert_eq!(
        hex_string(&blake2_256(&preimage)),
        "bcc14ff18214924ec497fe7a22726e3020adfe353e6ed25d2560aaec91427bd6",
    );
    // The pallet fn follows the identical layout for the mock u64 account.
    let mut mock_preimage = Vec::new();
    mock_preimage.extend_from_slice(crate::RECEIPT_DOMAIN);
    mock_preimage.extend_from_slice(&9u64.encode());
    mock_preimage.extend_from_slice(&7u64.encode());
    mock_preimage.extend_from_slice(&1u16.encode());
    mock_preimage.extend_from_slice(&3u32.encode());
    mock_preimage.extend_from_slice(&2u32.encode());
    mock_preimage.push(crate::RECEIPT_SCOPE_CHUNK);
    mock_preimage.extend_from_slice(&5u32.encode());
    mock_preimage.extend_from_slice(&[0xAAu8; 32]);
    assert_eq!(
        Aggregation::receipt_digest(
            &9u64,
            7,
            1,
            3,
            2,
            crate::RECEIPT_SCOPE_CHUNK,
            5,
            &[0xAAu8; 32]
        ),
        blake2_256(&mock_preimage),
    );
    // A different shard produces a different digest (replay separation
    // between concurrent shard rounds).
    assert_ne!(
        Aggregation::receipt_digest(
            &9u64,
            7,
            0,
            3,
            2,
            crate::RECEIPT_SCOPE_CHUNK,
            5,
            &[0xAAu8; 32]
        ),
        blake2_256(&mock_preimage),
    );

    // --- receipt digest V3 (FL protocol v4, payload-root bound) ----------
    let payload_root: [u8; 32] = core::array::from_fn(|i| (i + 32) as u8);
    let chunk_hash = [0xA5u8; 32];
    let mut v3_preimage = Vec::new();
    v3_preimage.extend_from_slice(crate::RECEIPT_V3_DOMAIN);
    v3_preimage.extend_from_slice(&4u32.encode());
    v3_preimage.extend_from_slice(&worker32); // AccountId32 == raw pubkey
    v3_preimage.extend_from_slice(&0x0102030405060708u64.encode());
    v3_preimage.extend_from_slice(&0x090Au16.encode());
    v3_preimage.extend_from_slice(&0x0B0C0D0Eu32.encode());
    v3_preimage.extend_from_slice(&0x0F101112u32.encode());
    v3_preimage.push(crate::RECEIPT_SCOPE_CHUNK);
    v3_preimage.extend_from_slice(&payload_root);
    v3_preimage.extend_from_slice(&0x13141516u32.encode());
    v3_preimage.extend_from_slice(&chunk_hash);
    assert_eq!(
        crate::receipt_digest_v3(
            4,
            &worker32,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            0x13141516,
            &chunk_hash,
        ),
        blake2_256(&v3_preimage),
    );
    assert_eq!(
        hex_string(&crate::receipt_digest_v3(
            4,
            &worker32,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            0x13141516,
            &chunk_hash,
        )),
        "b6bb003b0ee80ff389e1a836cc5a3e60cdd4612c4d871f86aec5590ef8addc8f",
    );

    // Protocol-6 completion receipt: the append-only V3 layout is unchanged,
    // but u32::MAX selects the complete-vector meaning and `chunk_hash` is the
    // full ordered masked-payload hash. Python twin:
    // `flchain_fl.receipts.receipt_digest_v3` with the same fixed inputs.
    let full_masked_payload_hash = [0x5Au8; 32];
    assert_eq!(
        hex_string(&crate::receipt_digest_v3(
            6,
            &worker32,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            crate::RECEIPT_V6_COMPLETION_INDEX,
            &full_masked_payload_hash,
        )),
        "fa1744e74ccf1a28734a24536ff1a1e5de6d8a7dabf31b073fecadbdf8577224",
    );
    // Protocol-14 cross-language completion-receipt goldens. Python twin:
    // `flchain_fl.receipts.completion_receipt_digest` in `fl/tests/test_receipts.py`.
    assert_eq!(
        hex_string(&crate::receipt_digest_v3(
            14,
            &worker32,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            crate::RECEIPT_V6_COMPLETION_INDEX,
            &full_masked_payload_hash,
        )),
        "08fa05c41f1cba1c7b2f54140d38a8a5acc8aded26aefe60b4872829e28b99bf",
    );
    let full_masked_payload_hash_a6 = [0xA6u8; 32];
    assert_eq!(
        hex_string(&crate::receipt_digest_v3(
            14,
            &worker32,
            0x0102030405060708,
            0x090A,
            0x0B0C0D0E,
            0x0F101112,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            crate::RECEIPT_V6_COMPLETION_INDEX,
            &full_masked_payload_hash_a6,
        )),
        "ee3ed310f95b73e42a83c0d6e40fdc38a293298b438f2bdc45303f6b8d34f05e",
    );

    // --- conflicting-proposal evidence digest (spec 45) ------------------
    // blake2_256(FLCHAIN-AGG-CONFLICT-V1 ‖ round_ctx_hash ‖ alt_hash).
    // Python twin: `flchain_fl.receipts.conflict_evidence_digest`.
    let alt_hash = [0xABu8; 32];
    assert_eq!(
        hex_string(&Aggregation::conflict_evidence_digest(&worker32, &alt_hash)),
        "130a5ae4abc3fa70baeace53451cee0d8e4ff4e54cc381460a9023ccc6dfc6ac",
    );

    // Tie the pallet helper itself to the same layout for the mock u64
    // account type; production AccountId32 supplies the 32-byte worker field
    // exercised by the cross-language golden above.
    let mut mock_v3_preimage = Vec::new();
    mock_v3_preimage.extend_from_slice(crate::RECEIPT_V3_DOMAIN);
    mock_v3_preimage.extend_from_slice(&4u32.encode());
    mock_v3_preimage.extend_from_slice(&9u64.encode());
    mock_v3_preimage.extend_from_slice(&7u64.encode());
    mock_v3_preimage.extend_from_slice(&1u16.encode());
    mock_v3_preimage.extend_from_slice(&3u32.encode());
    mock_v3_preimage.extend_from_slice(&2u32.encode());
    mock_v3_preimage.push(crate::RECEIPT_SCOPE_CHUNK);
    mock_v3_preimage.extend_from_slice(&payload_root);
    mock_v3_preimage.extend_from_slice(&5u32.encode());
    mock_v3_preimage.extend_from_slice(&chunk_hash);
    assert_eq!(
        Aggregation::receipt_digest_v3(
            4,
            &9u64,
            7,
            1,
            3,
            2,
            crate::RECEIPT_SCOPE_CHUNK,
            &payload_root,
            5,
            &chunk_hash,
        ),
        blake2_256(&mock_v3_preimage),
    );

    // Appending V3 evidence must not renumber historical SCALE variants.
    let conflict = crate::RoundChallengeEvidence::<u64>::ConflictingProposal {
        alternative_proposal_hash: [0u8; 32],
        signature: [0u8; 64],
    };
    let historical = crate::RoundChallengeEvidence::<u64>::SelectiveOmission {
        worker: 9,
        scope: crate::RECEIPT_SCOPE_CHUNK,
        index: 5,
        payload_hash: chunk_hash,
        signature: [0u8; 64],
    };
    let v3 = crate::RoundChallengeEvidence::<u64>::SelectiveOmissionV3 {
        worker: 9,
        protocol_version: 4,
        payload_root,
        chunk_index: 5,
        chunk_hash,
        signature: [0u8; 64],
    };
    assert_eq!(conflict.encode()[0], 0);
    assert_eq!(historical.encode()[0], 1);
    assert_eq!(v3.encode()[0], 2);

    // --- proposal binding hash ---------------------------------------------
    let mut proposal_preimage = Vec::new();
    proposal_preimage.extend_from_slice(crate::PROPOSAL_BINDING_DOMAIN);
    proposal_preimage.extend_from_slice(&[1u8; 32]); // round ctx hash
    proposal_preimage.extend_from_slice(&[2u8; 32]); // participant root
    proposal_preimage.extend_from_slice(&[3u8; 32]); // transcript root
    proposal_preimage.extend_from_slice(&[4u8; 32]); // aggregate sketch hash
    proposal_preimage.extend_from_slice(&blake2_256(b"bafy-checkpoint"));
    proposal_preimage.extend_from_slice(&[5u8; 32]); // da manifest hash
    assert_eq!(
        hex_string(&blake2_256(&proposal_preimage)),
        "8d6bf5a10fa7e2ef16ad80060e90f53a11e3c43c1b7bdfdd88b3c86f8f21a92f",
    );
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Spec 14 (M5): committee round-loss reports
// ---------------------------------------------------------------------------

const VSET: [u8; 32] = [0x77u8; 32];

#[test]
fn round_loss_median_flows_into_outcome_and_epoch_delta() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, hash) = run_round_to_attesting(task);

        // Two reports while Attesting; median (lower for even) = 300.
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(101),
            task,
            1,
            500,
            VSET
        ));
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(102),
            task,
            1,
            300,
            VSET
        ));

        // Finalize via attestation quorum: the median is folded into the
        // round outcome.
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(101),
            task,
            hash,
            true
        ));
        assert_ok!(Aggregation::attest_round(
            RuntimeOrigin::signed(102),
            task,
            hash,
            true
        ));
        let outcome = Aggregation::round_outcomes((task, 0, 1)).expect("outcome");
        assert_eq!(outcome.loss_report, Some((300, VSET)));
        assert_eq!(Aggregation::epoch_round_loss_delta(task, 1), Some(300));

        // A post-finalize report re-computes the median in place:
        // sorted [300, 500, 900] -> 500.
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(103),
            task,
            1,
            900,
            VSET
        ));
        assert_eq!(
            Aggregation::round_outcomes((task, 0, 1))
                .unwrap()
                .loss_report,
            Some((500, VSET))
        );
        assert_eq!(Aggregation::epoch_round_loss_delta(task, 1), Some(500));
        // Unmapped epochs stay None.
        assert_eq!(Aggregation::epoch_round_loss_delta(task, 2), None);
    });
}

#[test]
fn round_loss_rejects_non_committee_duplicate_and_vset_mismatch() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, _hash) = run_round_to_attesting(task);

        assert_noop!(
            Aggregation::report_round_loss(RuntimeOrigin::signed(ANYONE), task, 1, 100, VSET),
            crate::Error::<Test>::NotCommitteeMember
        );
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(101),
            task,
            1,
            100,
            VSET
        ));
        assert_noop!(
            Aggregation::report_round_loss(RuntimeOrigin::signed(101), task, 1, 200, VSET),
            crate::Error::<Test>::DuplicateLossReport
        );
        // The first report pinned the validation set for the round.
        assert_noop!(
            Aggregation::report_round_loss(RuntimeOrigin::signed(102), task, 1, 200, [0x11u8; 32]),
            crate::Error::<Test>::ValidationSetMismatch
        );
    });
}

#[test]
fn round_loss_window_is_attesting_or_finalized_only() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));

        // Open phase: no proposal to evaluate yet.
        assert_noop!(
            Aggregation::report_round_loss(RuntimeOrigin::signed(101), task, 1, 100, VSET),
            crate::Error::<Test>::LossReportWindowClosed
        );

        run_round_to_finalized(task);
        // Finalized (pre-settle) accepts reports.
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(101),
            task,
            1,
            250,
            VSET
        ));
        assert_eq!(
            Aggregation::round_outcomes((task, 0, 1))
                .unwrap()
                .loss_report,
            Some((250, VSET))
        );

        // spec 45: a permissionless Settle no longer closes the window — a
        // late committee report within LossReportWindowBlocks still lands
        // (and still folds into the outcome the rewards path reads).
        assert_ok!(Aggregation::settle_round(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(102),
            task,
            1,
            400,
            VSET
        ));
        // The second committee report landed post-settle and is folded into
        // the outcome (lower median of {250, 400} = 250).
        assert_eq!(Aggregation::round_loss_reports((task, 0, 1)).len(), 2);
        assert_eq!(
            Aggregation::round_outcomes((task, 0, 1))
                .unwrap()
                .loss_report,
            Some((250, VSET))
        );

        // Past the window the report is refused even though the outcome is
        // still on chain.
        let outcome = Aggregation::round_outcomes((task, 0, 1)).unwrap();
        let window = <<Test as crate::Config>::LossReportWindowBlocks as Get<u32>>::get();
        System::set_block_number(outcome.finalized_at.unwrap() + u64::from(window) + 1);
        assert_noop!(
            Aggregation::report_round_loss(RuntimeOrigin::signed(103), task, 1, 900, VSET),
            crate::Error::<Test>::LossReportWindowClosed
        );
    });
}

#[test]
fn round_loss_reports_cleared_on_new_attempt() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let (_leader, _hash) = run_round_to_attesting(task);
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(101),
            task,
            1,
            100,
            VSET
        ));
        assert_eq!(Aggregation::round_loss_reports((task, 0, 1)).len(), 1);

        // Time the attempt out: the retry opens attempt 2 and drops the
        // stale reports (they bound attempt 1's proposed checkpoint).
        let deadline = Aggregation::rounds(task, 0).unwrap().phase_deadline;
        System::set_block_number(deadline + 1);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(Aggregation::rounds(task, 0).unwrap().attempt, 2);
        assert!(Aggregation::round_loss_reports((task, 0, 1)).is_empty());

        // The reporter may report again for the new attempt's proposal —
        // with a fresh validation-set pin.
        let (_leader, _hash) = run_round_to_attesting(task);
        assert_ok!(Aggregation::report_round_loss(
            RuntimeOrigin::signed(101),
            task,
            1,
            -50,
            [0x11u8; 32]
        ));
    });
}

// ---------------------------------------------------------------------------
// M7: finality-gated round seed
// ---------------------------------------------------------------------------

/// Drive a fresh task to `CommitClosed`, install `hash` as the block hash at
/// height `hash_at`, advance the head to `now` and finalize the seed.
fn seed_with_block_hash(now: u64, hash_at: u64, hash: [u8; 32]) -> [u8; 32] {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        frame_system::BlockHash::<Test>::insert(hash_at, sp_runtime::testing::H256::from(hash));
        System::set_block_number(now);
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        Aggregation::rounds(task, 0)
            .expect("round exists")
            .seed
            .expect("seed finalized")
    })
}

#[test]
fn round_seed_is_deterministic_and_reads_the_lagged_hash() {
    // SeedFinalityLagBlocks = 3 (mock): at head 10 the entropy block is 7.
    let base = seed_with_block_hash(10, 7, [0u8; 32]);

    // Deterministic: identical chain state yields the identical seed.
    assert_eq!(base, seed_with_block_hash(10, 7, [0u8; 32]));

    // Changing the hash of the LAGGED block changes the seed.
    let biased = seed_with_block_hash(10, 7, [0xAAu8; 32]);
    assert_ne!(base, biased);

    // Changing a FRESH (non-final) hash — the parent — does NOT: the head
    // author can no longer bias the seed with the block that includes
    // `finalize_seed`.
    let fresh_tampered = seed_with_block_hash(10, 9, [0xAAu8; 32]);
    assert_eq!(base, fresh_tampered);
}

#[test]
fn round_seed_binds_the_round_context() {
    // Same block hashes, different attempt (leader timeout → retry): the
    // folded RoundContext (and attempt counter) changes the seed.
    let seed_attempt_1 = seed_with_block_hash(20, 17, [0x33u8; 32]);
    let seed_attempt_2 = new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        // Time the first attempt out (PhaseTimeoutBlocks = 10) to open
        // attempt 2 with a rotated leader.
        System::set_block_number(12);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let state = Aggregation::rounds(task, 0).expect("round");
        assert_eq!(state.attempt, 2);
        let leader = state.leader;
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        frame_system::BlockHash::<Test>::insert(
            17u64,
            sp_runtime::testing::H256::from([0x33u8; 32]),
        );
        System::set_block_number(20);
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        Aggregation::rounds(task, 0)
            .expect("round exists")
            .seed
            .expect("seed finalized")
    });
    assert_ne!(seed_attempt_1, seed_attempt_2);
}

// ---------------------------------------------------------------------------
// Per-shard rounds + epoch barrier (spec 21)
// ---------------------------------------------------------------------------

fn shard_leader(task_id: u64, shard: u16) -> u64 {
    Aggregation::rounds(task_id, shard)
        .expect("shard round exists")
        .leader
}

/// Drive shard `shard`'s current attempt from Open to Attesting via the
/// legacy V2.0 skip (no commitments registered for the shard).
fn run_shard_round_to_attesting(task_id: u64, shard: u16) {
    ensure_legacy_commitment(task_id, shard);
    let leader = shard_leader(task_id, shard);
    assert_ok!(Aggregation::close_commits_shard(
        RuntimeOrigin::signed(leader),
        task_id,
        shard
    ));
    assert_ok!(Aggregation::finalize_seed_shard(
        RuntimeOrigin::signed(leader),
        task_id,
        shard
    ));
    assert_ok!(Aggregation::propose_aggregate_shard(
        RuntimeOrigin::signed(leader),
        task_id,
        shard,
        [1u8; 32],
        [2u8; 32],
        [3u8; 32],
        b"bafy-shard-checkpoint".to_vec(),
        [4u8; 32],
    ));
}

#[test]
fn legacy_calls_alias_shard_zero() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        // The shard-explicit crank sees the SAME live round (one state
        // machine, two call encodings).
        assert_noop!(
            Aggregation::crank_round_shard(RuntimeOrigin::signed(ANYONE), task, 0),
            crate::Error::<Test>::DeadlineNotReached,
        );
        // Legacy and shard-explicit transitions interleave on shard 0.
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::finalize_seed_shard(
            RuntimeOrigin::signed(leader),
            task,
            0
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::SeedFinalized
        );
    });
}

#[test]
fn fast_shard_cannot_run_a_round_ahead_of_the_epoch_barrier() {
    // Spec 23 regression: before the barrier gate, a shard whose round
    // finalized could crank its NEXT round while a sibling still owed the
    // current epoch. That round then finalized against the wrong training
    // epoch and — because the barrier bookkeeping was keyed by task only —
    // completed the next epoch's barrier ALONE, advancing task.epoch past
    // an epoch the sibling never contributed to.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Shard 0 finalizes epoch0's round; shard 1 is still running.
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch0);

        // Even long past the cadence interval, shard 0 cannot open round 2
        // while the barrier waits on shard 1.
        System::set_block_number(System::block_number() + 1_000);
        assert!(Aggregation::epoch_barrier_pending(task, 0));
        assert_noop!(
            Aggregation::crank_round_shard(RuntimeOrigin::signed(ANYONE), task, 0),
            crate::Error::<Test>::EpochBarrierPending,
        );
        // The sibling is NOT gated — it still owes this epoch a round.
        assert!(!Aggregation::epoch_barrier_pending(task, 1));

        // Shard 1 completes the barrier: the epoch advances once, and the
        // carried-forward expectation set still names BOTH shards.
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        let epoch1 = TaskRegistry::tasks(task).expect("task").epoch;
        assert_eq!(epoch1, epoch0 + 1);
        let mut carried = Aggregation::epoch_active_shards(task, epoch1).to_vec();
        carried.sort_unstable();
        assert_eq!(carried, vec![0, 1]);

        // Shard 0 may now open round 2 — and finalizing it ALONE must not
        // advance the epoch again, because shard 1 is still expected.
        assert!(!Aggregation::epoch_barrier_pending(task, 0));
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch1);
        assert!(Aggregation::finalized_epoch_rounds(task, epoch1).is_none());
        assert!(Aggregation::epoch_barrier_pending(task, 0));
    });
}

#[test]
fn parallel_shard_rounds_advance_epoch_only_at_the_barrier() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(
            Aggregation::epoch_active_shards(task, epoch0).to_vec(),
            vec![0, 1]
        );

        // Shard 1 finalizes first: the barrier holds the epoch back.
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch0);
        assert_eq!(
            Aggregation::epoch_shard_progress(task, epoch0).to_vec(),
            vec![(1, 1)]
        );
        assert!(!Aggregation::is_epoch_round_finalized(task, epoch0));

        // Shard 0 completes the barrier: the epoch advances exactly once,
        // the barrier resets, and the epoch->round index records EVERY
        // shard round of the epoch (spec 22).
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch0 + 1);
        assert!(Aggregation::epoch_shard_progress(task, epoch0).is_empty());
        // Spec 23: the finalized shard set carries forward as the NEXT
        // epoch's expectation set, so neither shard can complete that
        // barrier alone.
        assert!(Aggregation::epoch_active_shards(task, epoch0).is_empty());
        let mut carried = Aggregation::epoch_active_shards(task, epoch0 + 1).to_vec();
        carried.sort_unstable();
        assert_eq!(carried, vec![0, 1]);
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, epoch0)
                .expect("epoch index")
                .into_inner(),
            vec![(1, 1), (0, 1)]
        );
        assert!(Aggregation::is_epoch_round_finalized(task, epoch0));

        // Each shard archived its own outcome and canonical checkpoint.
        assert_eq!(
            Aggregation::round_outcomes((task, 0, 1))
                .expect("outcome")
                .shard_index,
            0
        );
        assert_eq!(
            Aggregation::round_outcomes((task, 1, 1))
                .expect("outcome")
                .shard_index,
            1
        );
        assert!(Aggregation::canonical_checkpoint(task, 0).is_some());
        assert!(Aggregation::canonical_checkpoint(task, 1).is_some());
    });
}

#[test]
fn shard_rounds_have_independent_state_and_seeds() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Driving shard 1 leaves shard 0 untouched.
        let leader1 = shard_leader(task, 1);
        assert_ok!(Aggregation::close_commits_shard(
            RuntimeOrigin::signed(leader1),
            task,
            1
        ));
        assert_eq!(
            Aggregation::rounds(task, 1).expect("state").phase,
            RoundPhase::CommitClosed
        );
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::Open
        );

        // Concurrent seeds differ: the derivation folds the shard-bound
        // RoundContext hash.
        let leader0 = shard_leader(task, 0);
        assert_ok!(Aggregation::close_commits_shard(
            RuntimeOrigin::signed(leader0),
            task,
            0
        ));
        assert_ok!(Aggregation::finalize_seed_shard(
            RuntimeOrigin::signed(leader0),
            task,
            0
        ));
        assert_ok!(Aggregation::finalize_seed_shard(
            RuntimeOrigin::signed(leader1),
            task,
            1
        ));
        let seed0 = Aggregation::rounds(task, 0).expect("state").seed;
        let seed1 = Aggregation::rounds(task, 1).expect("state").seed;
        assert!(seed0.is_some() && seed1.is_some());
        assert_ne!(seed0, seed1);
    });
}

#[test]
fn shard_rounds_scope_participants_to_their_shard() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch = TaskRegistry::tasks(task).expect("task").epoch;
        // One V2.1 commitment, on shard 1 only.
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 1,
                shard_index: 1,
                update_root: [9u8; 32],
                vector_len: Some(4),
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
        // spec 45: shard 0 may only open because SOMEONE committed for it.
        // Commit a DIFFERENT worker's V2.1 commitment so worker 1 (whose
        // V2.1 commitment is for shard 1) stays a non-participant there —
        // and so shard 0's cohort still requires the openings path.
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: 2,
                shard_index: 0,
                update_root: [8u8; 32],
                vector_len: Some(4),
                payload_root: None,
                masked_payload_hash: [0u8; 32],
            },
        );
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        let leader0 = shard_leader(task, 0);
        assert_ok!(Aggregation::close_commits_shard(
            RuntimeOrigin::signed(leader0),
            task,
            0
        ));
        assert_ok!(Aggregation::finalize_seed_shard(
            RuntimeOrigin::signed(leader0),
            task,
            0
        ));
        // The worker's commitment is for shard 1: it is not a participant
        // of shard 0's round …
        assert_noop!(
            Aggregation::submit_openings_shard(
                RuntimeOrigin::signed(1),
                task,
                0,
                BoundedVec::default()
            ),
            crate::Error::<Test>::NotRoundParticipant,
        );
        // … and shard 0's only committed worker never opened. Dropping it
        // leaves no participant (it holds no opening, so the drop is legal).
        assert_noop!(
            Aggregation::close_openings_shard(RuntimeOrigin::signed(leader0), task, 0, vec![2]),
            crate::Error::<Test>::NoOpeningParticipants,
        );

        // Shard 1 (which owns the V2.1 commitment) must run the openings
        // pipeline — the legacy skip is rejected there …
        let leader1 = shard_leader(task, 1);
        assert_ok!(Aggregation::close_commits_shard(
            RuntimeOrigin::signed(leader1),
            task,
            1
        ));
        assert_ok!(Aggregation::finalize_seed_shard(
            RuntimeOrigin::signed(leader1),
            task,
            1
        ));
        assert_noop!(
            Aggregation::propose_aggregate_shard(
                RuntimeOrigin::signed(leader1),
                task,
                1,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy".to_vec(),
                [4u8; 32],
            ),
            crate::Error::<Test>::OpeningsRequired,
        );
        // … while shard 0, which has NO shard-0 commitments at all, cannot
        // use the legacy skip either (MED-1: an empty round must not
        // finalize and write an arbitrary checkpoint).
        assert_noop!(
            Aggregation::propose_aggregate_shard(
                RuntimeOrigin::signed(leader0),
                task,
                0,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy".to_vec(),
                [4u8; 32],
            ),
            crate::Error::<Test>::OpeningsRequired,
        );
    });
}

#[test]
fn epoch_loss_delta_sums_across_shard_rounds() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Committee loss reports land per shard round while Attesting.
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::report_round_loss_shard(
            RuntimeOrigin::signed(101),
            task,
            0,
            1,
            200,
            VSET
        ));
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        // Barrier incomplete: no epoch aggregate yet.
        assert_eq!(Aggregation::epoch_round_loss_delta(task, epoch0), None);

        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::report_round_loss_shard(
            RuntimeOrigin::signed(101),
            task,
            1,
            1,
            50,
            VSET
        ));
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        // Spec 22: the epoch's loss delta is the sum of BOTH shard rounds'
        // committee medians, and the epoch index lists both rounds.
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, epoch0)
                .expect("epoch index")
                .into_inner(),
            vec![(0, 1), (1, 1)]
        );
        assert_eq!(Aggregation::epoch_round_loss_delta(task, epoch0), Some(250));

        // A late report on one shard re-medians only that shard's term:
        // shard 0 sorted [200, 400] -> lower median 200 (unchanged sum).
        assert_ok!(Aggregation::report_round_loss_shard(
            RuntimeOrigin::signed(102),
            task,
            0,
            1,
            400,
            VSET
        ));
        assert_eq!(Aggregation::epoch_round_loss_delta(task, epoch0), Some(250));
    });
}

#[test]
fn prune_removes_only_its_shard_entry_from_epoch_index() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        run_shard_round_to_attesting(task, 0);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert!(Aggregation::is_epoch_round_finalized(task, epoch0));

        // Settle both shard rounds, open the next rounds, and put shard 0's
        // round 1 past retention (RetentionRounds = 2 -> needs round 3).
        assert_ok!(Aggregation::settle_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0,
            1
        ));
        assert_ok!(Aggregation::settle_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1,
            1
        ));

        // Root prune bypasses retention: drop shard 0's round 1 (the next
        // round must be open so round 1 is no longer current — advance past
        // the round cadence first).
        System::set_block_number(System::block_number() + 100);
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_ok!(Aggregation::prune_round_shard(
            RuntimeOrigin::root(),
            task,
            0,
            1
        ));

        // Shard 1's entry keeps the epoch index (and the settlement gate)
        // alive; the loss aggregate now covers the remaining shard only.
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, epoch0)
                .expect("epoch index")
                .into_inner(),
            vec![(1, 1)]
        );
        assert!(Aggregation::is_epoch_round_finalized(task, epoch0));

        // Pruning the last shard entry keeps the key (empty list) so the
        // rewards settlement gate stays true (Codex P1).
        System::set_block_number(System::block_number() + 100);
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_ok!(Aggregation::prune_round_shard(
            RuntimeOrigin::root(),
            task,
            1,
            1
        ));
        assert!(Aggregation::is_epoch_round_finalized(task, epoch0));
        assert_eq!(
            Aggregation::finalized_epoch_rounds(task, epoch0)
                .expect("key retained")
                .into_inner(),
            vec![]
        );
    });
}

#[test]
fn alignment_ledger_migration_is_batched_across_blocks() {
    // Codex P1: clearing RoundAlignment must not walk the whole prefix in
    // a single upgrade block. Tests use a 2-key batch so five entries
    // take three hooks to finish.
    new_test_ext().execute_with(|| {
        use frame_support::traits::{Hooks, StorageVersion};
        use frame_support::weights::Weight;

        for epoch in 1u32..=5 {
            let entry: BoundedVec<(u16, u64, i32), ConstU32<64>> =
                BoundedVec::try_from(vec![(0, 1u64, 100)]).expect("one entry");
            crate::RoundAlignment::<Test>::insert(epoch as u64, epoch, entry);
        }
        assert_eq!(crate::RoundAlignment::<Test>::iter().count(), 5);

        StorageVersion::new(0).put::<Aggregation>();
        let _ = <Aggregation as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(StorageVersion::get::<Aggregation>(), StorageVersion::new(0));
        assert!(crate::RoundAlignmentMigrateCursor::<Test>::get().is_some());
        // New-format triples are skipped, not deleted (Codex P1).
        assert_eq!(crate::RoundAlignment::<Test>::iter().count(), 5);

        let _ = <Aggregation as Hooks<u64>>::on_initialize(1);
        assert_eq!(StorageVersion::get::<Aggregation>(), StorageVersion::new(0));
        assert_eq!(crate::RoundAlignment::<Test>::iter().count(), 5);

        let _ = <Aggregation as Hooks<u64>>::on_initialize(2);
        assert_eq!(StorageVersion::get::<Aggregation>(), StorageVersion::new(1));
        assert_eq!(crate::RoundAlignment::<Test>::iter().count(), 5);
        assert_eq!(
            <Aggregation as Hooks<u64>>::on_initialize(3),
            Weight::zero()
        );
    });
}

#[test]
fn alignment_migration_preserves_new_format_entries() {
    // Codex P1: a live round may write the new triple layout while the
    // walker is still running. Those keys must survive.
    new_test_ext().execute_with(|| {
        use codec::Encode;
        use frame_support::storage::unhashed;
        use frame_support::traits::{Hooks, StorageVersion};

        let new_entry: BoundedVec<(u16, u64, i32), ConstU32<64>> =
            BoundedVec::try_from(vec![(0, 7u64, 1_000)]).expect("one entry");
        crate::RoundAlignment::<Test>::insert(1u64, 1u32, new_entry.clone());

        // A compact-length-prefixed pair list cannot decode as triples.
        #[derive(Encode, Debug)]
        struct LegacyPair(u64, i32);
        let old: BoundedVec<LegacyPair, ConstU32<64>> =
            BoundedVec::try_from(vec![LegacyPair(9, -1)]).expect("one pair");
        unhashed::put_raw(
            &crate::RoundAlignment::<Test>::hashed_key_for(2u64, 2u32),
            &old.encode(),
        );

        StorageVersion::new(0).put::<Aggregation>();
        let _ = <Aggregation as Hooks<u64>>::on_runtime_upgrade();
        // Two keys, test limit 2: one visit finishes the prefix.
        let _ = <Aggregation as Hooks<u64>>::on_initialize(1);
        assert_eq!(StorageVersion::get::<Aggregation>(), StorageVersion::new(1));
        assert_eq!(
            crate::RoundAlignment::<Test>::get(1u64, 1u32).into_inner(),
            vec![(0, 7u64, 1_000)]
        );
        assert_eq!(
            crate::RoundAlignment::<Test>::get(2u64, 2u32).into_inner(),
            vec![(0, 9u64, -1)]
        );
    });
}

#[test]
fn live_alignment_mutate_preserves_unmigrated_legacy_scores() {
    // Codex P1: a sibling shard may write alignment while the cursor
    // migration has not yet visited this key. Decode the legacy pairs
    // first so ValueQuery does not replace them with an empty vector.
    new_test_ext().execute_with(|| {
        use codec::Encode;
        use frame_support::storage::unhashed;

        #[derive(Encode, Debug)]
        struct LegacyPair(u64, i32);
        let old: BoundedVec<LegacyPair, ConstU32<64>> =
            BoundedVec::try_from(vec![LegacyPair(9, -1)]).expect("one pair");
        unhashed::put_raw(
            &crate::RoundAlignment::<Test>::hashed_key_for(1u64, 1u32),
            &old.encode(),
        );

        Aggregation::ensure_round_alignment_migrated(1, 1);
        crate::RoundAlignment::<Test>::mutate(1u64, 1u32, |entries| {
            entries.retain(|(shard, _, _)| *shard != 1);
            let _ = entries.try_push((1, 8u64, 500));
        });
        assert_eq!(
            crate::RoundAlignment::<Test>::get(1u64, 1u32).into_inner(),
            vec![(0, 9u64, -1), (1, 8u64, 500)]
        );
    });
}

// --- S6a: robust outlier statistic over the opened projection -----------

#[test]
fn s6a_scores_the_cohort_and_flags_a_coordinate_wise_outlier() {
    // The point of S6a: an update that is norm-bounded (so every existing
    // check passes) but wildly off-direction shows up in the random
    // projection, and the chain publishes WHO. Observe-only — the flagged
    // worker is still a participant and still folds into the aggregate.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;

        // Five workers pulling roughly together, plus one far off.
        let honest: Vec<_> = (1u64..=5)
            .map(|w| worker_vector(vec![10, -20, 30, -4, 5, 60, -7, 8], w as u8))
            .collect();
        let rogue = worker_vector(
            vec![9_000, -9_000, 9_000, -9_000, 9_000, -9_000, 9_000, -9_000],
            6,
        );
        for (index, vector) in honest.iter().enumerate() {
            register_v2_commitment(task, epoch, info_for(index as u64 + 1, vector));
        }
        register_v2_commitment(task, epoch, info_for(6, &rogue));

        let leader = run_to_seed_finalized(task);
        for (index, vector) in honest.iter().enumerate() {
            assert_ok!(Aggregation::submit_openings(
                RuntimeOrigin::signed(index as u64 + 1),
                task,
                bounded_openings(openings_for(task, vector)),
            ));
        }
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(6),
            task,
            bounded_openings(openings_for(task, &rogue)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![],
        ));

        assert_eq!(
            Aggregation::round_excluded(task, 0).map(|v| v.to_vec()),
            None,
        );
        assert!(Aggregation::round_audit_pending(task, 0));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::SeedFinalized
        );
        ANOMALY_REQUESTS.with(|r| assert_eq!(*r.borrow(), vec![1, 2, 3, 4, 5, 6]));
        // No deadline reset / duplicate requests when the leader retries.
        let deadline = Aggregation::rounds(task, 0).unwrap().phase_deadline;
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase_deadline,
            deadline
        );
        ANOMALY_REQUESTS.with(|r| assert_eq!(r.borrow().len(), 6));
        // All but one passing is not enough. An arbitrary caller can poll.
        ANOMALY_VERDICTS.with(|r| *r.borrow_mut() = (1..6).map(|w| (w, true)).collect());
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
        assert!(Aggregation::round_audit_pending(task, 0));
        ANOMALY_VERDICTS.with(|r| r.borrow_mut().push((6, true)));
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
        assert!(!Aggregation::round_audit_pending(task, 0));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::OpeningsVerified
        );
        assert_eq!(Aggregation::round_excluded(task, 0).unwrap().len(), 0);
        // OBSERVE-ONLY: the flagged worker is still in the participant set.
        // If this ever changes without S6b's data-plane work, the aggregate
        // and the on-chain sketch check disagree and every round fails.
        assert!(
            Aggregation::round_participants(task, 0)
                .unwrap()
                .contains(&6),
            "S6a must not remove anyone from the aggregate",
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Aggregation(crate::Event::RoundOutliersScored {
                applicable: true,
                excluded: 1,
                cohort: 6,
                ..
            })
        )));
    });
}

#[test]
fn s6a_leaves_a_small_cohort_unscored_rather_than_clean() {
    // Median/MAD are not estimators on 2 samples. An ABSENT RoundExcluded is
    // "unchecked"; an EMPTY one would read as "checked and clean", and an
    // operator acting on that difference is exactly who this distinction
    // protects.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let wv1 = worker_vector(vec![11, -22, 33, -4, 5, 60, -7, 8], 1);
        let wv2 = worker_vector(
            vec![9_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000],
            2,
        );
        register_v2_commitment(task, epoch, info_for(1, &wv1));
        register_v2_commitment(task, epoch, info_for(2, &wv2));

        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &wv1)),
        ));
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(2),
            task,
            bounded_openings(openings_for(task, &wv2)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![],
        ));

        assert!(
            Aggregation::round_excluded(task, 0).is_none(),
            "a cohort below MinRobustCohort must be UNSCORED, not scored clean",
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Aggregation(crate::Event::RoundOutliersScored {
                applicable: false,
                ..
            })
        )));
    });
}

#[test]
fn legacy_sketch_reporter_is_live_leader_of_legacy_worker_shard() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        const LEGACY_WORKER: u64 = 1;
        const V21_WORKER: u64 = 2;
        const NO_COMMITMENT: u64 = 3;
        ensure_legacy_commitment(task, 0);
        register_v2_commitment(
            task,
            epoch,
            crate::V2CommitmentInfo {
                worker: V21_WORKER,
                shard_index: 0,
                update_root: [2u8; 32],
                vector_len: Some(FIXTURE_SKETCH_DIM as u32),
                payload_root: Some([5u8; 32]),
                masked_payload_hash: [0u8; 32],
            },
        );
        // No round is open yet, so nobody is authorized.
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &LEGACY_WORKER,
            &AGG_A
        ));
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &LEGACY_WORKER,
            &AGG_B
        ));
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        let other = other_aggregator(leader);

        assert!(Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &LEGACY_WORKER,
            &leader
        ));
        // A different bonded aggregator is not the round leader.
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &LEGACY_WORKER,
            &other
        ));
        // V2.1 commitments are verified only by on-chain openings.
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &V21_WORKER,
            &leader
        ));
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &NO_COMMITMENT,
            &leader
        ));
        // Only the task's live epoch has a live round.
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch + 1,
            &LEGACY_WORKER,
            &leader
        ));

        run_round_to_finalized(task);
        assert!(!Aggregation::is_legacy_sketch_reporter(
            task,
            epoch,
            &LEGACY_WORKER,
            &leader
        ));
    });
}

#[test]
fn failed_epoch_advance_rolls_back_barrier_completion() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            b"bafy-checkpoint".to_vec(),
            [4u8; 32],
        ));
        // Force `advance_task_epoch_unchecked` to fail at the barrier.
        pallet_task_registry::Tasks::<Test>::mutate(task, |maybe| {
            maybe.as_mut().expect("task").status = pallet_task_registry::TaskStatus::Pending;
        });
        assert!(Aggregation::finalize_unattested(RuntimeOrigin::signed(ANYONE), task).is_err());
        assert!(Aggregation::finalized_epoch_rounds(task, epoch).is_none());
        assert!(Aggregation::canonical_checkpoint(task, 0).is_none());
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::Attesting
        );
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch);
    });
}

#[test]
fn security_production_rejects_zero_da_commitment() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        let leader = current_leader(task);
        assert_ok!(Aggregation::close_commits(
            RuntimeOrigin::signed(leader),
            task
        ));
        assert_ok!(Aggregation::finalize_seed(
            RuntimeOrigin::signed(leader),
            task
        ));
        crate::AllowUnattested::<Test>::put(false);
        assert_noop!(
            Aggregation::propose_aggregate(
                RuntimeOrigin::signed(leader),
                task,
                [1; 32],
                [2; 32],
                [3; 32],
                b"cid".to_vec(),
                [0; 32],
            ),
            crate::Error::<Test>::DataAvailabilityCommitmentRequired
        );
        assert!(Aggregation::rounds(task, 0).unwrap().proposal.is_none());
    });
}

#[test]
fn anomaly_unverifiable_or_failed_closes_without_leader_penalty_or_retry() {
    for failed in [false, true] {
        new_test_ext().execute_with(|| {
            let task = setup_v2_task();
            let epoch = TaskRegistry::tasks(task).unwrap().epoch;
            let vector = worker_vector(vec![1; 8], 1);
            register_v2_commitment(task, epoch, info_for(1, &vector));
            let leader = run_to_seed_finalized(task);
            crate::RoundParticipants::<Test>::insert(
                task,
                0,
                frame_support::BoundedVec::<u64, ConstU32<8>>::try_from(vec![1]).unwrap(),
            );
            crate::RoundAuditPending::<Test>::insert(task, 0, true);
            let before = aggregator_bond(leader);
            if failed {
                ANOMALY_VERDICTS.with(|r| r.borrow_mut().push((1, false)));
            } else {
                System::set_block_number(Aggregation::rounds(task, 0).unwrap().phase_deadline + 1);
            }
            assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
            let round = Aggregation::rounds(task, 0).unwrap();
            assert_eq!(round.phase, RoundPhase::Closed);
            assert_eq!(round.attempt, 1);
            assert_eq!(aggregator_bond(leader), before);
            assert!(Aggregation::canonical_checkpoint(task, 0).is_none());
            assert!(Aggregation::aborted_audit_epoch(task, epoch));
        });
    }
}

#[test]
fn rejected_anomaly_requests_keep_the_evidence_barrier_until_abort() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        ANOMALY_REQUEST_ACCEPTED.with(|accepted| accepted.set(false));
        let vectors: Vec<_> = (1..=6)
            .map(|worker| {
                worker_vector(vec![if worker == 6 { 9_000 } else { 10 }; 8], worker as u8)
            })
            .collect();
        for (index, vector) in vectors.iter().enumerate() {
            register_v2_commitment(task, epoch, info_for(index as u64 + 1, vector));
        }
        let leader = run_to_seed_finalized(task);
        for (index, vector) in vectors.iter().enumerate() {
            assert_ok!(Aggregation::submit_openings(
                RuntimeOrigin::signed(index as u64 + 1),
                task,
                bounded_openings(openings_for(task, vector)),
            ));
        }
        let bond = aggregator_bond(leader);
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        assert!(Aggregation::round_audit_pending(task, 0));
        ANOMALY_REQUESTS.with(|requests| assert_eq!(requests.borrow().len(), 6));
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::SeedFinalized
        );
        assert!(Aggregation::canonical_checkpoint(task, 0).is_none());
        System::set_block_number(Aggregation::rounds(task, 0).unwrap().phase_deadline + 1);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
        assert!(Aggregation::aborted_audit_epoch(task, epoch));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Closed
        );
        assert_eq!(aggregator_bond(leader), bond);
    });
}

#[test]
fn delivery_timeout_after_cleared_evidence_is_not_leader_misconduct() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let vector = worker_vector(vec![1; 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &vector));
        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &vector))
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        crate::RoundAuditPending::<Test>::insert(task, 0, false);
        let before = aggregator_bond(leader);
        System::set_block_number(Aggregation::rounds(task, 0).unwrap().phase_deadline + 1);
        assert_ok!(Aggregation::crank_round(RuntimeOrigin::signed(99), task));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Closed
        );
        assert_eq!(aggregator_bond(leader), before);
        assert!(Aggregation::aborted_audit_epoch(task, epoch));
    });
}

#[test]
fn bad_proposal_after_evidence_does_not_frame_workers() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let vector = worker_vector(vec![1; 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &vector));
        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &vector))
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        crate::RoundAuditPending::<Test>::insert(task, 0, false);
        let before = aggregator_bond(leader);
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1; 32],
            [2; 32],
            [9; 32],
            b"bad-proposal".to_vec(),
            [4; 32]
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::Closed
        );
        assert!(aggregator_bond(leader) < before);
        assert!(Aggregation::aborted_audit_epoch(task, epoch));
    });
}

#[test]
fn dead_committed_shard_barrier_release_marks_epoch_aborted_while_empty_sibling_does_not() {
    // Committed shard closing must mark AbortedAuditEpochs before releasing
    // the barrier so rewards abstains instead of slashing honest committed
    // workers for MissingSketchOpening.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        ensure_legacy_commitment(task, 1);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        let mut now = 1u64;
        for _ in 1..=3u32 {
            let state = Aggregation::rounds(task, 0).expect("state");
            now = now.max(state.phase_deadline) + 1;
            System::set_block_number(now);
            assert_ok!(Aggregation::crank_round_shard(
                RuntimeOrigin::signed(ANYONE),
                task,
                0
            ));
        }
        assert_eq!(
            Aggregation::rounds(task, 0).expect("state").phase,
            RoundPhase::Closed
        );
        assert!(Aggregation::aborted_audit_epoch(task, epoch0));

        // Shard 1 can still finalize and release the barrier to unblock epoch0 + 1,
        // while epoch0 remains aborted for rewards settlement.
        run_shard_round_to_attesting(task, 1);
        assert_ok!(Aggregation::finalize_unattested_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));
        assert_eq!(TaskRegistry::tasks(task).expect("task").epoch, epoch0 + 1);
        assert!(Aggregation::aborted_audit_epoch(task, epoch0));
    });

    // An uncommitted bootstrap-opened sibling shard closing must NOT abort the
    // epoch for a committed sibling shard.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task_with_shards(2);
        let epoch0 = TaskRegistry::tasks(task).expect("task").epoch;
        ensure_legacy_commitment(task, 0);
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            0
        ));
        assert_ok!(Aggregation::crank_round_shard(
            RuntimeOrigin::signed(ANYONE),
            task,
            1
        ));

        let mut now = 1u64;
        for _ in 1..=3u32 {
            let state = Aggregation::rounds(task, 1).expect("state");
            now = now.max(state.phase_deadline) + 1;
            System::set_block_number(now);
            assert_ok!(Aggregation::crank_round_shard(
                RuntimeOrigin::signed(ANYONE),
                task,
                1
            ));
        }
        assert_eq!(
            Aggregation::rounds(task, 1).expect("state").phase,
            RoundPhase::Closed
        );
        assert!(!Aggregation::aborted_audit_epoch(task, epoch0));
    });
}

#[test]
fn submit_openings_rejected_while_round_audit_pending() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let vectors: Vec<_> = (1..=6)
            .map(|worker| {
                worker_vector(vec![if worker == 6 { 9_000 } else { 10 }; 8], worker as u8)
            })
            .collect();
        let dropped_vec = worker_vector(vec![10; 8], 7);
        for (index, vector) in vectors.iter().enumerate() {
            register_v2_commitment(task, epoch, info_for(index as u64 + 1, vector));
        }
        register_v2_commitment(task, epoch, info_for(7, &dropped_vec));
        let leader = run_to_seed_finalized(task);
        for (index, vector) in vectors.iter().enumerate() {
            assert_ok!(Aggregation::submit_openings(
                RuntimeOrigin::signed(index as u64 + 1),
                task,
                bounded_openings(openings_for(task, vector)),
            ));
        }
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![7]
        ));
        assert!(Aggregation::round_audit_pending(task, 0));
        // Dropped worker 7 cannot sneak an opening in during the anomaly audit
        // window to frame the honest leader for selective omission.
        assert_noop!(
            Aggregation::submit_openings(
                RuntimeOrigin::signed(7),
                task,
                bounded_openings(openings_for(task, &dropped_vec)),
            ),
            crate::Error::<Test>::PhaseMismatch
        );
    });
}

#[test]
fn paused_blocks_retry_and_close_empty_epoch_but_allows_anomaly_resolution() {
    // 1. Failing an in-flight attempt while paused closes cleanly instead of
    //    opening a new retry attempt.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let vector = worker_vector(vec![1; 8], 1);
        register_v2_commitment(task, epoch, info_for(1, &vector));
        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &vector)),
        ));
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), true));
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1; 32],
            [2; 32],
            [9; 32],
            b"bad-while-paused".to_vec(),
            [4; 32],
        ));
        let state = Aggregation::rounds(task, 0).unwrap();
        assert_eq!(state.phase, RoundPhase::Closed);
        assert_eq!(state.attempt, 1);
    });

    // 2. An in-flight anomaly audit can still resolve via crank_round while
    //    paused, and emits RoundOpeningsVerified on pass.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let vectors: Vec<_> = (1..=6)
            .map(|worker| {
                worker_vector(vec![if worker == 6 { 9_000 } else { 10 }; 8], worker as u8)
            })
            .collect();
        for (index, vector) in vectors.iter().enumerate() {
            register_v2_commitment(task, epoch, info_for(index as u64 + 1, vector));
        }
        let leader = run_to_seed_finalized(task);
        for (index, vector) in vectors.iter().enumerate() {
            assert_ok!(Aggregation::submit_openings(
                RuntimeOrigin::signed(index as u64 + 1),
                task,
                bounded_openings(openings_for(task, vector)),
            ));
        }
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![]
        ));
        assert!(Aggregation::round_audit_pending(task, 0));
        ANOMALY_VERDICTS.with(|verdicts| {
            let mut list = verdicts.borrow_mut();
            for worker in 1..=6u64 {
                list.push((worker, true));
            }
        });
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), true));
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_eq!(
            Aggregation::rounds(task, 0).unwrap().phase,
            RoundPhase::OpeningsVerified
        );
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Aggregation(crate::Event::RoundOpeningsVerified {
                task_id,
                shard_index: 0,
                participants: 6,
                dropped: 0,
                ..
            }) if task_id == task
        )));
    });

    // 3. close_empty_epoch respects Paused.
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        assert_ok!(Aggregation::crank_round(
            RuntimeOrigin::signed(ANYONE),
            task
        ));
        assert_ok!(Aggregation::set_paused(RuntimeOrigin::root(), true));
        assert_noop!(
            Aggregation::close_empty_epoch(task, epoch),
            crate::Error::<Test>::Paused
        );
    });
}

#[test]
fn close_openings_deduplicates_dropped_and_zero_bond_suppresses_leader_slashed() {
    new_test_ext().execute_with(|| {
        let task = setup_v2_task();
        let epoch = TaskRegistry::tasks(task).unwrap().epoch;
        let v1 = worker_vector(vec![1; 8], 1);
        let v2 = worker_vector(vec![2; 8], 2);
        register_v2_commitment(task, epoch, info_for(1, &v1));
        register_v2_commitment(task, epoch, info_for(2, &v2));
        let leader = run_to_seed_finalized(task);
        assert_ok!(Aggregation::submit_openings(
            RuntimeOrigin::signed(1),
            task,
            bounded_openings(openings_for(task, &v1)),
        ));
        // Passing worker 2 twice in `dropped` deduplicates to dropped = 1.
        assert_ok!(Aggregation::close_openings(
            RuntimeOrigin::signed(leader),
            task,
            vec![2, 2],
        ));
        assert!(System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Aggregation(crate::Event::RoundOpeningsVerified {
                task_id,
                participants: 1,
                dropped: 1,
                ..
            }) if task_id == task
        )));

        // Drain the leader's aggregator bond to 0, then trigger a wrong-aggregate
        // slash: LeaderSlashed must not be emitted when 0 was actually slashed.
        let _ = TaskRegistry::slash_aggregator_bond(&leader, 10_000);
        assert_eq!(aggregator_bond(leader), 0);
        System::reset_events();
        assert_ok!(Aggregation::propose_aggregate(
            RuntimeOrigin::signed(leader),
            task,
            [1; 32],
            [2; 32],
            [9; 32],
            b"bad-zero-bond".to_vec(),
            [4; 32],
        ));
        assert!(!System::events().iter().any(|record| matches!(
            record.event,
            RuntimeEvent::Aggregation(crate::Event::LeaderSlashed { .. })
        )));
    });
}
