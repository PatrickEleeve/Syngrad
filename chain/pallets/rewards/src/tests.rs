use crate as flchain_rewards;

use flchain_fl_pow as pallet_fl_pow;
use flchain_task_registry as pallet_task_registry;
use frame_support::{
    BoundedVec, PalletId, assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU16, ConstU32, ConstU64, ConstU128},
};
use sp_runtime::BuildStorage;
use sp_runtime::Perbill;

use crate::{
    ContributionScore, DEFAULT_REPUTATION, SketchVerificationStatus, SlashReason,
    contribution_weights,
};
use pallet_fl_pow::FlPowObserver;
use pallet_task_registry::{CreateTaskParams, VerificationProfile};

type Block = frame_system::mocking::MockBlock<Test>;
frame_support::parameter_types! { pub static RewardsActive: bool = true; }

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        TaskRegistry: pallet_task_registry,
        FlPow: pallet_fl_pow,
        Rewards: flchain_rewards,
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
    type MaxTrainSteps = ConstU32<500>;
    type RewardsActive = RewardsActive;
    type MinVerifierBond = ConstU128<1_000>;
    type MaxVerifiers = ConstU32<64>;
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
    type MinWorkersPerShard = ConstU32<1>;
    type MaxActiveTasks = ConstU32<64>;
    type EpochProvider = ConstU32<0>;
    type TaskEpochObserver = ();
    type TaskCompletionGuard = ();
    type WorkerUnbondGuard = TestWorkerUnbondGuard;
    type VerifierUnbondGuard = ();
    type TaskRuntimeFingerprint = ();
    type TaskCompletionObserver = ();
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<true>;
    type Currency = Balances;
    type WeightInfo = ();
    type MinWorkerBond = ConstU128<1_000>;
    type EconomicSafetyMarginX100 = ConstU32<300>;
    type AuditProbabilityBps = ConstU16<2_500>;
    type AuditFailureSlashBps = ConstU16<1_000>;
    type MaxRewardPerCommitment = <Test as crate::Config>::BaseRewardPerCommitment;
    type AllowUnpricedTasks = frame_support::traits::ConstBool<true>;
    type MinAggregatorBond = ConstU128<5_000>;
    type DefaultUnbondingDelayBlocks = frame_support::traits::ConstU64<0>;
    type TaskCompletionCooldownBlocks = frame_support::traits::ConstU64<0>;
    type MaxCheckpointCidLen = ConstU32<96>;
    // Low floor so the reward-conservation tests can under-fund a task.
    type MinTaskRewardBudget = ConstU128<100>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

parameter_types! {
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
    pub const TestRewardPalletId: PalletId = PalletId(*b"fl/rewar");
}

/// Mock audit committee (unused by these tests, required by fl-pow Config).
pub struct TestCommittee;
impl pallet_fl_pow::AuditCommitteeProvider<u64> for TestCommittee {
    fn is_member(who: &u64) -> bool {
        matches!(who, 90..=92)
    }
    fn member_count() -> u32 {
        3
    }
    fn members() -> Vec<u64> {
        vec![90, 91, 92]
    }
}

impl pallet_fl_pow::Config for Test {
    type EmptyEpochCleanup = ();
    type MaxAuditCommittee = ConstU32<7>;
    type MaxChallengeCommittee = ConstU32<14>;
    type MinAuditCommitteeSize = ConstU32<3>;
    type AuditVoteDeadlineBlocks = ConstU32<20>;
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
    // spec 47: worker-side audit-reveal miss slash (ADR 0058), same 500bps
    // as the verifier missed-reveal constant and the production runtime.
    type MissedAuditRevealSlashBps = ConstU32<1_000>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<16>;
    type MinTrainSteps = ConstU32<50>;
    type MaxTrainSteps = ConstU32<500>;
    type BlockTimeMs = ConstU64<3_000>;
    type TargetRoundTimeMs = ConstU64<30_000>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
    type MinDpSigmaQuantized = ConstU64<0>;
    type MaxDpSigmaQuantized = ConstU64<5_000_000>;
    type MaxSamplesPerRound = ConstU32<1_000_000>;
    // spec 48: production's per-step sample ceiling (ADR 0059).
    type MaxBatchSizePerStep = ConstU32<256>;
    type MaxVectorLen = ConstU32<2_000_000_000>;
    type WeightInfo = ();
    type AuditEntropyDelayBlocks = ConstU32<1>;
    type AuditCommitPhaseBlocks = ConstU32<10>;
    type CommitmentObserver = Rewards;
    type AuditCommittee = TestCommittee;
    type MaxAuditVotes = ConstU32<8>;
    type PruneRetentionEpochs = ConstU32<2>;
    type MaxDpBudgetMilli = ConstU64<0>;
    type EmptyEpochGraceBlocks = ConstU32<10>;
}

std::thread_local! {
    /// (task_id, epoch) pairs whose aggregation round the mock treats as
    /// `Finalized` (what flchain-aggregation's `FinalizedEpochRounds` index
    /// answers in the real runtime).
    static FINALIZED_ROUNDS: std::cell::RefCell<std::collections::BTreeSet<(u64, u32)>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
    static TERMINAL_FAILED_ROUNDS: std::cell::RefCell<std::collections::BTreeSet<(u64, u32)>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
    static CHAIN_EPOCH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static AUDIT_FINALITY_QUERIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Mock DPoS/session epoch used as the slash-escalation clock.
pub struct TestChainEpoch;
impl frame_support::traits::Get<u32> for TestChainEpoch {
    fn get() -> u32 {
        CHAIN_EPOCH.with(|cell| cell.get())
    }
}

fn set_chain_epoch(epoch: u32) {
    CHAIN_EPOCH.with(|cell| cell.set(epoch));
}

/// Mock of the aggregation pallet's round-finalized settlement gate.
pub struct TestRoundFinalized;
impl crate::RoundFinalizedProvider for TestRoundFinalized {
    fn is_finalized(task_id: u64, epoch: u32) -> bool {
        FINALIZED_ROUNDS.with(|set| set.borrow().contains(&(task_id, epoch)))
    }

    fn is_terminal_failure(task_id: u64, epoch: u32) -> bool {
        TERMINAL_FAILED_ROUNDS.with(|set| set.borrow().contains(&(task_id, epoch)))
    }
}

/// Real FL-PoW storage wiring used by the runtime, reproduced in the mock so
/// reward tests cover the cross-pallet settlement boundary.
pub struct TestAuditFinality;
impl crate::AuditFinalityProvider<u64> for TestAuditFinality {
    fn has_unresolved(epoch: u32, worker: &u64) -> bool {
        AUDIT_FINALITY_QUERIES.with(|count| count.set(count.get().saturating_add(1)));
        FlPow::has_unresolved_audit_work(epoch, worker)
    }
}

/// Mirrors the runtime worker-unbond guard over real FL-PoW and rewards state.
pub struct TestWorkerUnbondGuard;
impl flchain_task_registry::WorkerUnbondGuard<u64> for TestWorkerUnbondGuard {
    fn has_outstanding_liability(worker: &u64) -> bool {
        FlPow::has_open_audit_work(worker) || Rewards::has_unsettled_contributions(worker)
    }
}

fn take_audit_finality_queries() -> u32 {
    AUDIT_FINALITY_QUERIES.with(|count| {
        let observed = count.get();
        count.set(0);
        observed
    })
}

/// Mark the aggregation round for (task, epoch) as `Finalized` in the mock.
fn mark_round_finalized(task_id: u64, epoch: u32) {
    FINALIZED_ROUNDS.with(|set| {
        set.borrow_mut().insert((task_id, epoch));
    });
}

/// Mark a round as terminally failed for infrastructure/committee reasons.
fn mark_round_terminal_failure(task_id: u64, epoch: u32) {
    TERMINAL_FAILED_ROUNDS.with(|set| {
        set.borrow_mut().insert((task_id, epoch));
    });
}

std::thread_local! {
    /// (task_id, epoch) -> committee-median loss delta (what the aggregation
    /// pallet's `epoch_round_loss_delta` answers in the real runtime).
    static ROUND_LOSS: std::cell::RefCell<std::collections::BTreeMap<(u64, u32), i32>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// Mock of the aggregation pallet's committee loss-delta source (spec 14).
pub struct TestRoundLoss;
impl crate::RoundLossProvider for TestRoundLoss {
    fn loss_delta_milli(task_id: u64, epoch: u32) -> Option<i32> {
        ROUND_LOSS.with(|map| map.borrow().get(&(task_id, epoch)).copied())
    }
}

fn set_round_loss(task_id: u64, epoch: u32, delta_milli: i32) {
    ROUND_LOSS.with(|map| {
        map.borrow_mut().insert((task_id, epoch), delta_milli);
    });
}

std::thread_local! {
    /// (task_id, epoch, worker) -> the account the aggregation pallet would
    /// accept as that worker's legacy sketch reporter (live round leader).
    static LEGACY_SKETCH_REPORTERS: std::cell::RefCell<
        std::collections::BTreeMap<(u64, u32, u64), u64>,
    > = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// Mock of the aggregation pallet's legacy sketch-reporter authorization.
pub struct TestLegacySketchReporter;
impl crate::LegacySketchReporterProvider<u64> for TestLegacySketchReporter {
    fn is_authorized(task_id: u64, epoch: u32, worker: &u64, reporter: &u64) -> bool {
        LEGACY_SKETCH_REPORTERS
            .with(|map| map.borrow().get(&(task_id, epoch, *worker)) == Some(reporter))
    }
}

fn set_legacy_sketch_reporter(task_id: u64, epoch: u32, worker: u64, reporter: u64) {
    LEGACY_SKETCH_REPORTERS.with(|map| {
        map.borrow_mut().insert((task_id, epoch, worker), reporter);
    });
}

impl crate::Config for Test {
    type RewardsActive = RewardsActive;
    type MaxRewardRecipients = ConstU32<8>;
    type MaxSlashHistory = ConstU32<4>;
    type Currency = Balances;
    type RewardPalletId = TestRewardPalletId;
    type RewardMaturityDelay = ConstU64<2>;
    type MaxMatureRewardsPerCall = ConstU32<2>;
    type BaseRewardPerCommitment = ConstU128<100>;
    type RoundFinalized = TestRoundFinalized;
    type AuditFinality = TestAuditFinality;
    type MaxSamplesPerCommitment = ConstU32<4_096>;
    type MaxLossDeltaMilli = ConstU32<1_000>;
    type RoundLoss = TestRoundLoss;
    // No alignment source in the mock: every worker settles NEUTRAL, which
    // is byte-identical to the pre-S5 weighting.
    type Alignment = ();
    type ChainEpoch = TestChainEpoch;
    type LegacySketchReporter = TestLegacySketchReporter;
}

fn new_test_ext() -> sp_io::TestExternalities {
    RewardsActive::set(true);
    FINALIZED_ROUNDS.with(|set| set.borrow_mut().clear());
    TERMINAL_FAILED_ROUNDS.with(|set| set.borrow_mut().clear());
    ROUND_LOSS.with(|map| map.borrow_mut().clear());
    LEGACY_SKETCH_REPORTERS.with(|map| map.borrow_mut().clear());
    CHAIN_EPOCH.with(|cell| cell.set(0));
    AUDIT_FINALITY_QUERIES.with(|cell| cell.set(0));
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    pallet_balances::GenesisConfig::<Test> {
        balances: (1u64..=100).map(|a| (a, 1_000_000u128)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis");
    storage.into()
}

/// Task creator whose escrow funds the reward pools in these tests.
const CREATOR: u64 = 50;
/// Test-only source of real currency used to seed backed claimable balances.
/// Production has no equivalent faucet: protocol rewards enter through task
/// escrow and the verified-commitment observer only.
const REWARD_FUNDER: u64 = 100;

fn fund_backed_reward(account: u64, amount: u128) {
    use frame_support::traits::{Currency, ExistenceRequirement};

    if amount > 0 {
        <Balances as Currency<u64>>::transfer(
            &REWARD_FUNDER,
            &Rewards::reward_pot_account(),
            amount,
            ExistenceRequirement::AllowDeath,
        )
        .expect("test funder covers backed reward");
        crate::ClaimableRewards::<Test>::mutate(account, |balance| {
            *balance = balance.checked_add(amount).expect("test reward fits");
        });
        crate::TotalRewardLiability::<Test>::mutate(|total| {
            *total = total.checked_add(amount).expect("test liability fits");
        });
    }
    if Rewards::reputation_scores(account) == 0 {
        crate::ReputationScores::<Test>::insert(account, DEFAULT_REPUTATION);
    }
}

#[test]
fn halted_rewards_preserve_claims_and_resume() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(1, 100);
        RewardsActive::set(false);
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(1), 100),
            crate::Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Rewards::mature_rewards(RuntimeOrigin::signed(1), 1),
            crate::Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(1), 1, 1),
            crate::Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(2), 0),
            crate::Error::<Test>::RewardsHalted
        );
        assert_eq!(crate::ClaimableRewards::<Test>::get(1), 100);
        assert_eq!(crate::TotalRewardLiability::<Test>::get(), 100);
        let root = sp_io::storage::root(sp_runtime::StateVersion::V1);
        <Rewards as FlPowObserver<u64>>::on_verified_commitment(0, 1, &1, 0, 10, 10, false);
        assert_eq!(sp_io::storage::root(sp_runtime::StateVersion::V1), root);
        RewardsActive::set(true);
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(1), 1));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(1),
            1,
            1
        ));
        assert_ok!(Rewards::claim_rewards(RuntimeOrigin::signed(1), 100));
        assert_eq!(crate::ClaimableRewards::<Test>::get(1), 0);
    });
}

#[test]
fn halt_preserves_funded_contributions_and_pending_maturity() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        RewardsActive::set(false);
        let root = sp_io::storage::root(sp_runtime::StateVersion::V1);
        note_commitment(task, 1, 8, 0, 256, 90, false);
        assert_eq!(sp_io::storage::root(sp_runtime::StateVersion::V1), root);
        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(99), 1, 8),
            crate::Error::<Test>::RewardsHalted
        );
        assert_eq!(Rewards::epoch_reward_pool(1), 100);
        assert_eq!(TaskRegistry::task_reward_escrow(task), 900);
        RewardsActive::set(true);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8
        ));
        let pending = Rewards::pending_reward_balances(7);
        assert!(pending > 0);
        System::set_block_number(12);
        RewardsActive::set(false);
        assert_noop!(
            Rewards::mature_rewards(RuntimeOrigin::signed(99), 8),
            crate::Error::<Test>::RewardsHalted
        );
        assert_eq!(Rewards::pending_reward_balances(7), pending);
        RewardsActive::set(true);
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(99), 8));
        assert_eq!(Rewards::claimable_rewards(7), pending);
        note_commitment(task, 2, 8, 0, 256, 90, false);
        assert_eq!(Rewards::epoch_reward_pool(2), 100);
        assert_eq!(TaskRegistry::task_reward_escrow(task), 800);
    });
}

#[test]
fn halted_commitment_audits_leave_no_reward_stats_but_keep_audit_effects() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(1_000);
        fund_backed_reward(8, 1_000);
        RewardsActive::set(false);
        for (worker, passed) in [(7, true), (8, false)] {
            note_commitment(task, 1, worker, 0, 256, 90, false);
            assert!(Rewards::epoch_task_contributions((task, 1, worker)).is_none());
            <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &worker, passed);
            assert!(!crate::EpochAuditStats::<Test>::contains_key(1, worker));
        }
        assert_eq!(
            pallet_task_registry::WorkerReliability::<Test>::get(7),
            Some(5_625)
        );
        assert_eq!(
            pallet_task_registry::WorkerReliability::<Test>::get(8),
            Some(4_375)
        );
        assert_eq!(Rewards::slash_count(8), 1);
        assert_eq!(Rewards::reward_balances(8), 900);
        RewardsActive::set(true);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8
        ));
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 7));
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 8));
    });
}

#[test]
fn pre_halt_contribution_audited_while_halted_settles_after_resume() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        RewardsActive::set(false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, true);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (1, 0));
        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(99), 1, 8),
            crate::Error::<Test>::RewardsHalted
        );
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (1, 0));
        RewardsActive::set(true);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8
        ));
        assert!(Rewards::pending_reward_balances(7) > 0);
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 7));
        assert_eq!(Rewards::slash_count(7), 0);
    });
}

#[test]
fn halted_task_audit_does_not_tally_against_a_live_sibling_contribution() {
    new_test_ext().execute_with(|| {
        let tasks: Vec<u64> = (0..18).map(|_| create_funded_task(1_000)).collect();
        for task in &tasks[..17] {
            note_commitment(*task, 1, 7, 0, 256, 90, false);
        }
        let halted_task = tasks[17];
        note_commitment(halted_task, 1, 8, 0, 256, 90, false);
        assert!(Rewards::epoch_worker_tasks_overflow(1, 7));
        RewardsActive::set(false);
        note_commitment(halted_task, 1, 7, 0, 256, 90, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(halted_task, 1, &7, true);
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 7));
    });
}

/// Create a funded V1 task and return its id.
fn create_funded_task(reward_budget: u128) -> u64 {
    let task_id = TaskRegistry::next_task_id();
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        CreateTaskParams {
            task_profile: Default::default(),
            epoch: 1,
            model_name: BoundedVec::try_from(b"reward-test".to_vec()).expect("model name"),
            parameter_count: 1_000,
            num_shards: 4,
            model_hash: [1u8; 32],
            min_train_steps: 10,
            crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
            expected_round_cost: 0,
            privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
        },
        reward_budget,
    ));
    task_id
}

/// Feed a verified commitment into the rewards pallet exactly the way the
/// fl-pow pallet does on-chain (via the FlPowObserver wiring).
fn note_commitment(
    task_id: u64,
    epoch: u32,
    worker: u64,
    shard_index: u16,
    num_samples: u32,
    num_steps: u32,
    requires_sketch: bool,
) {
    <Rewards as FlPowObserver<u64>>::on_verified_commitment(
        task_id,
        epoch,
        &worker,
        shard_index,
        num_samples,
        num_steps,
        requires_sketch,
    );
}

/// Rewrite a spec-34 draw into the state shape left by the retired design:
/// the aggregate pool and contribution remain, but its currency was burned
/// and neither the global nor epoch-local backing counter covers it.
fn simulate_legacy_unbacked_pool(epoch: u32, amount: u128) {
    use frame_support::traits::Currency;

    let pot = Rewards::reward_pot_account();
    let (imbalance, remainder) = <Balances as Currency<u64>>::slash(&pot, amount);
    assert_eq!(remainder, 0);
    drop(imbalance);

    let remaining_epoch_backing = Rewards::backed_epoch_reward_pool(epoch)
        .checked_sub(amount)
        .expect("test legacy rewrite is covered by epoch backing");
    if remaining_epoch_backing == 0 {
        crate::BackedEpochRewardPool::<Test>::remove(epoch);
    } else {
        crate::BackedEpochRewardPool::<Test>::insert(epoch, remaining_epoch_backing);
    }
    crate::TotalEpochPoolLiability::<Test>::mutate(|total| {
        *total = total
            .checked_sub(amount)
            .expect("test legacy rewrite is covered by global backing");
    });
}

#[test]
fn legacy_reward_funding_is_retired_and_legacy_ious_are_not_claimable() {
    new_test_ext().execute_with(|| {
        crate::RewardBalances::<Test>::insert(7, 777);

        assert_noop!(
            Rewards::fund_account(RuntimeOrigin::root(), 7, 1),
            crate::Error::<Test>::LegacyRewardFundingRetired,
        );
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(7), 1),
            crate::Error::<Test>::InsufficientClaimableRewards,
        );

        assert_eq!(Rewards::legacy_reward_balances(7), 777);
        assert_eq!(Rewards::claimable_rewards(7), 0);
        assert_eq!(Rewards::total_reward_liability(), 0);
        assert_eq!(Rewards::reward_pot_balance(), 0);
    });
}

#[test]
fn pending_rewards_mature_in_bounded_batches_only_after_the_delay() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        for (worker, shard) in [(7, 0), (8, 1), (9, 2)] {
            note_commitment(task, 1, worker, shard, 256, 90, false);
        }

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::next_reward_id(), 3);
        assert_eq!(Rewards::maturity_cursor(), 0);
        let pending_total: u128 = [7, 8, 9]
            .into_iter()
            .map(Rewards::pending_reward_balances)
            .sum();
        assert!(pending_total > 0);
        assert_eq!(pending_total, Rewards::total_reward_liability());
        assert_eq!(Rewards::reward_pot_balance(), pending_total);
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(7), 1),
            crate::Error::<Test>::InsufficientClaimableRewards,
        );
        assert_noop!(
            Rewards::mature_rewards(RuntimeOrigin::signed(99), 0),
            crate::Error::<Test>::InvalidMaturityBatch,
        );

        // A premature crank is an idempotent no-op.
        System::set_block_number(11);
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(99), 10));
        assert_eq!(Rewards::maturity_cursor(), 0);

        // Runtime MaxMatureRewardsPerCall is two, even when the caller asks
        // for more. The second call drains the third FIFO entry.
        System::set_block_number(12);
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(99), 10));
        assert_eq!(Rewards::maturity_cursor(), 2);
        assert!(Rewards::pending_rewards(2).is_some());
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(99), 10));
        assert_eq!(Rewards::maturity_cursor(), 3);
        assert!(Rewards::pending_rewards(2).is_none());
        assert_eq!(
            [7, 8, 9]
                .into_iter()
                .map(Rewards::claimable_rewards)
                .sum::<u128>(),
            pending_total,
        );
        assert_eq!(Rewards::total_reward_liability(), pending_total);
        assert_eq!(Rewards::reward_pot_balance(), pending_total);
    });
}

#[test]
fn claims_are_signed_partial_atomic_and_cannot_be_replayed() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 1_000);
        let worker_free_before = Balances::free_balance(7);

        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(7), 0),
            crate::Error::<Test>::ZeroClaimAmount,
        );
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(8), 1),
            crate::Error::<Test>::InsufficientClaimableRewards,
        );
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(7), 1_001),
            crate::Error::<Test>::InsufficientClaimableRewards,
        );

        assert_ok!(Rewards::claim_rewards(RuntimeOrigin::signed(7), 400));
        assert_eq!(Balances::free_balance(7), worker_free_before + 400);
        assert_eq!(Rewards::claimable_rewards(7), 600);
        assert_eq!(Rewards::total_reward_liability(), 600);
        assert_eq!(Rewards::total_rewards_claimed(), 400);
        assert_eq!(Rewards::reward_pot_balance(), 600);

        assert_ok!(Rewards::claim_rewards(RuntimeOrigin::signed(7), 600));
        assert_eq!(Balances::free_balance(7), worker_free_before + 1_000);
        assert_eq!(Rewards::claimable_rewards(7), 0);
        assert_eq!(Rewards::total_reward_liability(), 0);
        assert_eq!(Rewards::total_rewards_claimed(), 1_000);
        assert_eq!(Rewards::reward_pot_balance(), 0);
        assert_noop!(
            Rewards::claim_rewards(RuntimeOrigin::signed(7), 1),
            crate::Error::<Test>::InsufficientClaimableRewards,
        );
    });
}

#[test]
fn preclaim_slash_reduces_pending_and_burns_matching_pot_backing() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        let pending_before = Rewards::pending_reward_balances(7);
        let pot_before = Rewards::reward_pot_balance();
        let burned_before = Rewards::total_rewards_burned();
        let expected_slash = pending_before / 10;
        assert!(expected_slash > 0);
        assert_eq!(pot_before, pending_before);

        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            1,
        ));
        assert_eq!(
            Rewards::pending_reward_balances(7),
            pending_before - expected_slash,
        );
        assert_eq!(Rewards::pending_slash_debt(7), expected_slash);
        assert_eq!(Rewards::reward_pot_balance(), pot_before - expected_slash);
        assert_eq!(
            Rewards::total_rewards_burned(),
            burned_before + expected_slash,
        );
        assert_eq!(
            Rewards::total_reward_liability(),
            pending_before - expected_slash,
        );

        System::set_block_number(12);
        assert_ok!(Rewards::mature_rewards(RuntimeOrigin::signed(99), 2));
        assert_eq!(Rewards::pending_reward_balances(7), 0);
        assert_eq!(Rewards::pending_slash_debt(7), 0);
        assert_eq!(
            Rewards::claimable_rewards(7),
            pending_before - expected_slash,
        );
        assert_eq!(
            Rewards::reward_pot_balance(),
            Rewards::total_reward_liability()
        );
    });
}

#[test]
fn settlement_postcheck_rolls_back_an_unbacked_legacy_pool() {
    use frame_support::traits::Currency;

    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        assert_eq!(Rewards::epoch_reward_pool(1), 100);

        // Simulate pre-spec-34 state: an epoch-pool number exists, but its
        // creator funding was burned and the new liability counter is empty.
        let pot = Rewards::reward_pot_account();
        let (imbalance, remainder) = <Balances as Currency<u64>>::slash(&pot, 100);
        assert_eq!(remainder, 0);
        drop(imbalance);
        crate::TotalEpochPoolLiability::<Test>::put(0);

        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::root(), 1, 8),
            crate::Error::<Test>::RewardPotInsolvent,
        );
        assert_eq!(Rewards::epoch_reward_pool(1), 100);
        assert_eq!(Rewards::next_reward_id(), 0);
        assert_eq!(Rewards::pending_reward_balances(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
        assert!(!Rewards::settled_epoch(1));
    });
}

#[test]
fn legacy_epoch_pool_cannot_borrow_another_epochs_new_backing() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let legacy_task = create_funded_task(1_000);
        note_commitment(legacy_task, 1, 7, 0, 256, 90, false);
        simulate_legacy_unbacked_pool(1, 100);

        let backed_task = create_funded_task(1_000);
        note_commitment(backed_task, 2, 8, 0, 256, 90, false);

        // Global accounting is solvent because only epoch 2's new draw is a
        // liability. It must not make epoch 1's retired pool settleable.
        assert_eq!(Rewards::reward_pot_balance(), 100);
        assert_eq!(Rewards::total_epoch_pool_liability(), 100);
        assert_eq!(Rewards::epoch_reward_pool(1), 100);
        assert_eq!(Rewards::backed_epoch_reward_pool(1), 0);
        assert_eq!(Rewards::epoch_reward_pool(2), 100);
        assert_eq!(Rewards::backed_epoch_reward_pool(2), 100);

        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(99), 1, 8),
            crate::Error::<Test>::EpochRewardPoolBackingMismatch,
        );
        assert_eq!(Rewards::epoch_reward_pool(1), 100);
        assert_eq!(Rewards::pending_reward_balances(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
    });
}

#[test]
fn legacy_epoch_pool_cannot_mix_with_a_new_draw_for_the_same_epoch() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        simulate_legacy_unbacked_pool(1, 100);

        // A second, real spec-34 draw is attributed to epoch 1. The aggregate
        // pool now mixes 100 legacy units with 100 backed units and remains
        // fail-closed despite the global pot/counter being solvent.
        note_commitment(task, 1, 8, 1, 256, 90, false);
        assert_eq!(Rewards::reward_pot_balance(), 100);
        assert_eq!(Rewards::total_epoch_pool_liability(), 100);
        assert_eq!(Rewards::epoch_reward_pool(1), 200);
        assert_eq!(Rewards::backed_epoch_reward_pool(1), 100);

        assert_noop!(
            Rewards::settle_epoch_rewards_batch(RuntimeOrigin::root(), 1, 8),
            crate::Error::<Test>::EpochRewardPoolBackingMismatch,
        );
        assert_eq!(Rewards::epoch_reward_pool(1), 200);
        assert_eq!(Rewards::backed_epoch_reward_pool(1), 100);
        assert_eq!(Rewards::next_reward_id(), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
        assert!(Rewards::epoch_contributions(1, 8).is_some());
    });
}

#[test]
fn healthy_settlement_drains_and_clears_epoch_backing() {
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        note_commitment(task, 1, 8, 1, 256, 90, false);
        assert_eq!(Rewards::epoch_reward_pool(1), 200);
        assert_eq!(Rewards::backed_epoch_reward_pool(1), 200);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            1,
        ));
        assert_eq!(
            Rewards::backed_epoch_reward_pool(1),
            Rewards::epoch_reward_pool(1),
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::epoch_reward_pool(1), 0);
        assert_eq!(Rewards::backed_epoch_reward_pool(1), 0);
        assert!(!crate::BackedEpochRewardPool::<Test>::contains_key(1));
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn slashing_escalates_and_tracks_history() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);

        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            1,
        ));
        let first_balance = Rewards::reward_balances(7);
        let first_history = Rewards::slash_history(7);
        assert_eq!(first_history.len(), 1);
        assert_eq!(first_history[0].applied_bps, 1_000);

        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            2,
        ));
        let second_history = Rewards::slash_history(7);
        assert_eq!(second_history.len(), 2);
        assert!(second_history[1].applied_bps > second_history[0].applied_bps);
        assert!(Rewards::reward_balances(7) < first_balance);
        assert!(Rewards::reputation_scores(7) < DEFAULT_REPUTATION);
    });
}

#[test]
fn slash_burns_reserved_worker_bond_even_with_zero_reward_balance() {
    use flchain_task_registry::WORKER_RESERVE_ID;
    use frame_support::traits::NamedReservableCurrency;

    new_test_ext().execute_with(|| {
        // Register a worker: reserves the 1_000 bond under WORKER_RESERVE_ID.
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            48,
            2_500,
            9_500,
            3,
        ));
        let bond_before = Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7);
        assert_eq!(bond_before, 1_000);
        // Worker has NO internal reward balance — the old code would have been a
        // no-op economic penalty.
        assert_eq!(Rewards::reward_balances(7), 0);

        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            1,
        ));

        // The reserved bond was slashed (burned).
        let bond_after = Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7);
        assert!(
            bond_after < bond_before,
            "reserved bond should be slashed: {bond_after} < {bond_before}"
        );
    });
}

/// A ContributionScore with neutral spec-14 multiplier inputs (no audits,
/// full reliability, zero loss delta).
fn base_score(
    account: u64,
    total_samples: u32,
    total_steps: u32,
    commitment_count: u32,
    shard_coverage: u32,
    quality_score: u32,
) -> ContributionScore<u64> {
    ContributionScore {
        account,
        total_samples,
        total_steps,
        commitment_count,
        shard_coverage,
        quality_score,
        audit_passes: 0,
        audit_failures: 0,
        reliability_bps: 10_000,
        loss_delta_milli: 0,
        // Neutral: full round credit, i.e. exactly the pre-S5 weighting, so
        // these tests keep asserting what they were written to assert.
        alignment_bps: 10_000,
    }
}

/// Loss-delta clip bound used by the pure weight tests (mirrors the mock
/// Config's `MaxLossDeltaMilli`).
const MAX_LOSS_DELTA: u32 = 1_000;

#[test]
fn contribution_weights_prioritize_high_value_contributors() {
    let weights = contribution_weights(
        &[
            base_score(1, 512, 200, 3, 2, 9_500),
            base_score(2, 128, 80, 1, 1, 8_500),
        ],
        MAX_LOSS_DELTA,
    );

    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
}

#[test]
fn contribution_weights_reward_unique_shard_coverage() {
    let weights = contribution_weights(
        &[
            base_score(1, 256, 120, 2, 2, 9_000),
            base_score(2, 256, 120, 2, 1, 9_000),
        ],
        MAX_LOSS_DELTA,
    );

    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
}

#[test]
fn deprecated_shapley_alias_still_works() {
    #[allow(deprecated)]
    let weights = crate::approximate_shapley_weights(&[
        base_score(1, 512, 200, 3, 2, 9_500),
        base_score(2, 128, 80, 1, 1, 8_500),
    ]);
    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
}

// ---------- Spec 14 scoring-input tests ----------

#[test]
fn audit_failures_lower_the_weight_via_pass_rate() {
    let mut flagged = base_score(1, 256, 120, 2, 1, 9_000);
    flagged.audit_failures = 2;
    let clean = base_score(2, 256, 120, 2, 1, 9_000);

    let weights = contribution_weights(&[flagged, clean], MAX_LOSS_DELTA);
    assert!(
        weights[1].1 > weights[0].1,
        "audit failures must cost weight"
    );

    // Pure passes are neutral-or-better, never a penalty.
    let mut audited = base_score(1, 256, 120, 2, 1, 9_000);
    audited.audit_passes = 3;
    let unaudited = base_score(2, 256, 120, 2, 1, 9_000);
    let weights = contribution_weights(&[audited, unaudited], MAX_LOSS_DELTA);
    assert!(weights[0].1 >= weights[1].1);
}

#[test]
fn reliability_folds_into_the_weight() {
    let mut flaky = base_score(1, 256, 120, 2, 1, 9_000);
    flaky.reliability_bps = 0;
    let reliable = base_score(2, 256, 120, 2, 1, 9_000);

    let weights = contribution_weights(&[flaky, reliable], MAX_LOSS_DELTA);
    assert!(
        weights[1].1 > weights[0].1,
        "low reliability must cost weight"
    );
}

#[test]
fn clipped_loss_delta_is_alpha_dominant_and_clipped() {
    let mut improving = base_score(1, 256, 120, 2, 1, 9_000);
    improving.loss_delta_milli = 500;
    let mut regressing = base_score(2, 256, 120, 2, 1, 9_000);
    regressing.loss_delta_milli = -500;

    let weights = contribution_weights(&[improving.clone(), regressing.clone()], MAX_LOSS_DELTA);
    assert!(weights[0].1 > weights[1].1);

    // Clipping: a delta far past the bound weighs the same as the bound.
    let mut outrageous = improving.clone();
    outrageous.loss_delta_milli = i32::MAX;
    let mut at_bound = regressing.clone();
    at_bound.account = 2;
    at_bound.loss_delta_milli = MAX_LOSS_DELTA as i32;
    let mut at_bound_twin = at_bound.clone();
    at_bound_twin.account = 1;
    let clipped = contribution_weights(&[outrageous, at_bound.clone()], MAX_LOSS_DELTA);
    let reference = contribution_weights(&[at_bound_twin, at_bound], MAX_LOSS_DELTA);
    assert_eq!(clipped[0].1, reference[0].1);
    assert_eq!(clipped[1].1, reference[1].1);
}

#[test]
fn observer_caps_self_reported_samples_per_commitment() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, u32::MAX, 90, false);
        note_commitment(task, 1, 10, 1, 100, 90, false);

        let score = Rewards::epoch_contributions(1, 10).expect("contribution recorded");
        // First commitment clamped to the 4_096 cap, second untouched.
        assert_eq!(score.total_samples, 4_096 + 100);
    });
}

#[test]
fn observer_counts_audit_passes_and_failures() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);

        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, true);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, true);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);

        assert_eq!(Rewards::epoch_audit_stats(1, 7), (2, 1));
        // The hard exclusion gate still fires on any failure.
        assert!(Rewards::epoch_audit_failures((task, 1, 7)));
    });
}

#[test]
fn splitting_settlement_batches_cannot_pay_more_than_the_full_batch() {
    // Spec 23 regression: ContributionWeights normalize WITHIN a batch, so a
    // singleton batch always weighted to 1.0 and paid the worker its full
    // base entitlement with NO quality multiplier. Settlement is a
    // permissionless crank, so a poorly-performing worker could simply
    // settle itself alone. The per-worker quality cap removes the incentive.
    let paid_together = new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 0, 256, 90, false);
        // Worker 10 failed audits; worker 20 passed.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &20, true);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        Rewards::reward_balances(10)
    });

    let paid_alone = new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 0, 256, 90, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &20, true);
        // The SAME epoch, settled one worker at a time.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            1,
        ));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            1,
        ));
        Rewards::reward_balances(10)
    });

    assert!(
        paid_alone <= paid_together,
        "settling alone paid MORE ({paid_alone} > {paid_together}) — batch \
         splitting is profitable again"
    );
}

#[test]
fn late_audit_failure_slashes_after_the_epoch_already_settled() {
    // Spec 23 regression: settlement is a permissionless crank, so a worker
    // can settle its epoch one block after submitting and have the audit
    // verdict land afterwards. Before the fix `on_audit_resolved` only wrote
    // EpochAuditFailures, which nothing read once the epoch was settled —
    // the AuditFailure slash was simply skipped.
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        let paid = Rewards::reward_balances(7);
        assert!(paid > 0, "worker should have been paid before the audit");
        let reputation_before = Rewards::reputation_scores(7);
        assert_eq!(Rewards::slash_count(7), 0);

        // The audit resolves LATE, after settlement removed the contribution.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);

        assert_eq!(Rewards::slash_count(7), 1);
        assert!(
            Rewards::reward_balances(7) < paid,
            "late audit failure must claw back the unclaimed reward ledger"
        );
        assert!(Rewards::reputation_scores(7) < reputation_before);
        // An audit that resolves BEFORE settlement keeps the old path: the
        // flag is set and settlement does the slashing (no double penalty).
        assert_eq!(Rewards::slash_count(7), 1);
    });
}

#[test]
fn provisional_failure_is_escrowed_then_excluded_from_rewards() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        fund_backed_reward(8, 1_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        note_commitment(task, 1, 8, 1, 128, 60, false);

        // Models the state after a base FAIL quorum: FL-PoW deliberately
        // retains its pending audit and unresolved counter through the fraud
        // challenge window. A permissionless caller may settle the ready
        // worker in the same bounded batch, but cannot pay the audited one.
        pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::insert(1, 7, 1);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 10_000);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
        assert!(Rewards::reward_balances(8) > 1_000);
        assert!(Rewards::epoch_contributions(1, 8).is_none());
        assert!(!Rewards::settled_epoch(1));

        // Terminal FAIL releases the FL-PoW gate and writes the normal
        // pre-settlement failure flag. Settlement now slashes and removes the
        // failed task contribution instead of paying it and clawing back only
        // the 10% late-audit penalty.
        pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::remove(1, 7);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn terminal_pass_releases_reward_escrow() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::insert(1, 7, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_some());

        pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::remove(1, 7);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, true);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert!(Rewards::reward_balances(7) > 0);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
    });
}

#[test]
fn delayed_selection_also_blocks_early_settlement() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        pallet_fl_pow::PendingSelectionsByEpochWorker::<Test>::insert(1, 7, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_some());

        // A non-selected delayed draw releases the selection-only escrow.
        pallet_fl_pow::PendingSelectionsByEpochWorker::<Test>::remove(1, 7);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert!(Rewards::reward_balances(7) > 0);
    });
}

#[test]
fn inconclusive_audit_withholds_all_work_without_slash_or_stats() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            48,
            2_500,
            9_500,
            3,
        ));
        let reliability_before = TaskRegistry::worker_capabilities(7)
            .expect("registered worker")
            .reliability_bps;
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        System::set_block_number(1);
        System::reset_events();

        <Rewards as FlPowObserver<u64>>::on_audit_inconclusive(task, 1, &7);
        <Rewards as FlPowObserver<u64>>::on_audit_inconclusive(task, 1, &7);

        assert!(Rewards::epoch_audit_inconclusive((task, 1, 7)));
        assert!(Rewards::epoch_audit_inconclusive_present(1, 7));
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (0, 0));
        assert_eq!(Rewards::slash_count(7), 0);
        assert_eq!(
            TaskRegistry::worker_capabilities(7)
                .expect("registered worker")
                .reliability_bps,
            reliability_before,
        );
        let withheld_events = System::events()
            .into_iter()
            .filter(|record| {
                matches!(
                    record.event,
                    RuntimeEvent::Rewards(crate::Event::AuditContributionWithheld {
                        task_id,
                        epoch: 1,
                        account: 7,
                    }) if task_id == task
                )
            })
            .count();
        assert_eq!(
            withheld_events, 1,
            "duplicate observer calls are idempotent"
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 10_000);
        assert_eq!(Rewards::slash_count(7), 0);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (0, 0));
        assert_eq!(
            TaskRegistry::worker_capabilities(7)
                .expect("registered worker")
                .reliability_bps,
            reliability_before,
        );
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(!Rewards::epoch_audit_inconclusive((task, 1, 7)));
        assert!(!Rewards::epoch_audit_inconclusive_present(1, 7));
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn inconclusive_task_is_withheld_but_clean_sibling_still_pays() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        note_commitment(task_b, 1, 7, 0, 256, 90, false);
        <Rewards as FlPowObserver<u64>>::on_audit_inconclusive(task_a, 1, &7);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));

        assert!(Rewards::reward_balances(7) > 10_000);
        assert!(Rewards::reward_balances(7) <= 10_100);
        assert_eq!(Rewards::slash_count(7), 0);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (0, 0));
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(Rewards::task_epoch_settled(task_a, 1));
        assert!(Rewards::task_epoch_settled(task_b, 1));
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn inconclusive_with_overflowed_task_index_fails_closed_without_slash() {
    new_test_ext().execute_with(|| {
        let tasks: Vec<u64> = (0..17).map(|_| create_funded_task(1_000)).collect();
        for (shard, task) in tasks.iter().enumerate() {
            note_commitment(*task, 1, 7, shard as u16, 32, 10, false);
        }
        assert!(Rewards::epoch_worker_tasks_overflow(1, 7));

        let omitted = tasks[16];
        assert!(Rewards::epoch_task_contributions((omitted, 1, 7)).is_none());
        <Rewards as FlPowObserver<u64>>::on_audit_inconclusive(omitted, 1, &7);
        assert!(Rewards::epoch_audit_inconclusive_present(1, 7));
        assert!(
            !Rewards::epoch_audit_inconclusive((omitted, 1, 7)),
            "overflowed tasks must not create unindexable per-task state"
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(7), 0);
        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(!Rewards::epoch_audit_inconclusive((omitted, 1, 7)));
        for task in &tasks {
            assert!(Rewards::epoch_task_contributions((*task, 1, 7)).is_none());
            assert!(!Rewards::epoch_audit_failures((*task, 1, 7)));
            assert!(!Rewards::epoch_audit_inconclusive((*task, 1, 7)));
            assert!(Rewards::epoch_sketch_status((*task, 1, 7)).is_none());
        }
        for _ in 0..2 {
            assert_ok!(Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::signed(99),
                1,
                8,
            ));
        }
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn failed_untracked_overflow_task_slashes_once_without_orphan_live_state() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let tasks: Vec<u64> = (0..17).map(|_| create_funded_task(1_000)).collect();
        for (shard, task) in tasks.iter().enumerate() {
            note_commitment(*task, 1, 7, shard as u16, 32, 10, false);
        }
        let omitted = tasks[16];
        assert!(Rewards::epoch_worker_tasks_overflow(1, 7));
        assert!(Rewards::epoch_task_contributions((omitted, 1, 7)).is_none());

        <Rewards as FlPowObserver<u64>>::on_audit_resolved(omitted, 1, &7, false);
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 7));
        assert!(Rewards::epoch_audit_failure_overflow_present(1, 7));
        assert!(
            !Rewards::epoch_audit_failures((omitted, 1, 7)),
            "an unindexed task must not create a live per-task failure value"
        );
        assert!(Rewards::epoch_audit_overflowed_task((1, 7, omitted)));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(Rewards::epoch_audit_failure_overflow_slashed(1, 7));
        assert!(!crate::EpochAuditFailureOverflowPresent::<Test>::contains_key(1, 7));
        for task in &tasks {
            assert!(Rewards::epoch_task_contributions((*task, 1, 7)).is_none());
            assert!(!Rewards::epoch_audit_failures((*task, 1, 7)));
            assert!(!Rewards::epoch_audit_inconclusive((*task, 1, 7)));
            assert!(Rewards::epoch_sketch_status((*task, 1, 7)).is_none());
        }

        // A duplicate/late delivery is covered by the deliberate persistent
        // overflow idempotency marker, not by leaked live failure state.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(omitted, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
    });
}

#[test]
fn worker_cleanup_does_not_scan_the_global_touched_task_prefix() {
    new_test_ext().execute_with(|| {
        let tracked = create_funded_task(100_000);
        note_commitment(tracked, 1, 7, 0, 128, 50, false);

        // Model a very large same-epoch global task prefix. The sentinel is
        // deliberately outside worker 7's bounded indexes: the old cleanup
        // walked the whole prefix and deleted it, making runtime work depend on
        // an unbounded global cardinality. Current valid admission cannot create
        // such an unindexed value; it is retained here solely as scan detector.
        let sentinel = 50_000u64;
        for task_id in sentinel..sentinel + 512 {
            crate::EpochTouchedTasks::<Test>::insert(1, task_id, true);
        }
        crate::EpochTaskContributions::<Test>::insert(
            (sentinel, 1, 7),
            crate::TaskContributionScore {
                total_samples: 1,
                total_steps: 1,
                commitment_count: 1,
                shard_coverage: 1,
                quality_score: 10_000,
            },
        );

        Rewards::remove_epoch_worker_state(1, &7);
        assert!(Rewards::epoch_task_contributions((tracked, 1, 7)).is_none());
        assert!(
            Rewards::epoch_task_contributions((sentinel, 1, 7)).is_some(),
            "cleanup regressed to an unbounded EpochTouchedTasks scan"
        );
        assert_eq!(
            crate::EpochTouchedTasks::<Test>::iter_prefix(1).count(),
            513
        );
    });
}

#[test]
fn legacy_overflow_audit_tallies_still_trigger_deferred_slashing() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        for _ in 0..17 {
            let task = create_funded_task(1_000);
            note_commitment(task, 1, 7, 0, 256, 90, false);
        }
        crate::EpochAuditStats::<Test>::insert(1, 7, (0, 1));
        assert!(!Rewards::epoch_audit_failure_overflow_present(1, 7));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(!crate::EpochAuditStats::<Test>::contains_key(1, 7));
    });
}

#[test]
fn late_audit_failure_does_not_stack_slashes_within_an_epoch() {
    // MED-3 regression: the late-audit path must be idempotent per
    // (task, epoch, worker). After the contribution is gone, each additional
    // audit failure for the same task-epoch must not slash again.
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 0);

        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);

        assert_eq!(Rewards::slash_count(7), 1);
    });
}

#[test]
fn audit_failure_before_and_after_settlement_does_not_double_slash() {
    // MED-3 regression: a failure that resolves BEFORE settlement is slashed
    // by the flag gate; a second verdict that lands AFTER settlement (when the
    // contribution is already gone) must not slash again.
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);

        // Fails BEFORE settlement: the flag is set, settlement does the slash.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(Rewards::reward_balances(7), 9_000);

        // A second verdict lands AFTER settlement: must not slash again.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(Rewards::reward_balances(7), 9_000);
    });
}

#[test]
fn late_audit_failure_on_a_second_task_is_not_suppressed() {
    // Codex P2: the idempotency marker is per (task, epoch, worker). A
    // penalty for task A at training epoch 1 must not swallow a later
    // failure on task B that also happens to be at epoch 1.
    new_test_ext().execute_with(|| {
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);

        // Contribution for epoch 1 is already gone. A late failure on a
        // different task at the same training-epoch number must still slash.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_b, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 2);
    });
}

#[test]
fn overflowed_failed_task_ids_do_not_double_slash_after_settlement() {
    // The worker-task index is a BoundedVec of 16. A 17th task creates no live
    // per-task reward/failure value, but its deliberate persistent overflow
    // marker must still make a late duplicate verdict idempotent.
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let mut tasks = Vec::new();
        for _ in 0..17 {
            tasks.push(create_funded_task(10_000));
        }
        for task in &tasks {
            note_commitment(*task, 1, 7, 0, 256, 90, false);
            <Rewards as FlPowObserver<u64>>::on_audit_resolved(*task, 1, &7, false);
        }
        assert_eq!(Rewards::epoch_audit_failed_tasks(1, 7).len(), 16);
        assert!(!Rewards::epoch_audit_failed_tasks_overflow(1, 7));
        assert!(Rewards::epoch_worker_tasks_overflow(1, 7));
        assert!(Rewards::epoch_audit_overflowed_task((1, 7, tasks[16])));
        assert_eq!(Rewards::slash_count(7), 0);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(Rewards::epoch_audit_failure_overflow_slashed(1, 7));

        // Late verdict for the omitted 17th task must not slash again.
        let omitted = tasks[16];
        assert!(!tasks[..16].contains(&omitted));
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(omitted, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(Rewards::epoch_audit_failure_slashed((omitted, 1, 7u64)));

        // A later task at the same training-epoch number is NOT covered by
        // the overflow-settlement marker (Codex P2).
        let extra = create_funded_task(10_000);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(extra, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 2);
    });
}

#[test]
fn late_audit_of_a_settled_task_does_not_flag_a_live_sibling() {
    // Codex P2: after A settles, a later contribution for task B at the
    // same training-epoch number must not make a late failed audit of A
    // look like a live contribution. That would set the task-agnostic
    // EpochAuditFailures flag and exclude B at settlement.
    new_test_ext().execute_with(|| {
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        let paid_after_a = Rewards::reward_balances(7);
        assert!(paid_after_a > 0);

        note_commitment(task_b, 1, 7, 0, 256, 90, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(!Rewards::epoch_audit_failures((task_b, 1, 7)));
        let after_a_penalty = Rewards::reward_balances(7);
        assert!(after_a_penalty < paid_after_a);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(Rewards::reward_balances(7) > after_a_penalty);
    });
}

#[test]
fn late_already_penalized_audit_does_not_poison_a_later_task() {
    // Codex P2: a duplicate late verdict must not leave EpochAuditFailures
    // set. A later contribution at the same training-epoch number would
    // otherwise be slashed at settlement despite never failing an audit.
    new_test_ext().execute_with(|| {
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(!Rewards::epoch_audit_failures((task_a, 1, 7)));
        assert!(!Rewards::epoch_audit_failures((task_b, 1, 7)));

        note_commitment(task_b, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert!(Rewards::reward_balances(7) > 0);
    });
}

#[test]
fn late_audit_stats_do_not_poison_a_reopened_epoch() {
    // Codex P2: a late verdict for settled task A must not leave
    // EpochAuditStats that task B inherits when it reuses the same
    // training-epoch number.
    new_test_ext().execute_with(|| {
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (0, 0));

        note_commitment(task_b, 1, 7, 0, 256, 90, false);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (0, 0));
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_b, 1, &7, true);
        assert_eq!(Rewards::epoch_audit_stats(1, 7), (1, 0));
    });
}

#[test]
fn slash_escalation_uses_chain_epoch_not_task_epoch() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        set_chain_epoch(5);
        // Task-local epochs 100 then 1 would invert a training-epoch window.
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            100,
        ));
        let first_bps = Rewards::slash_history(7)[0].applied_bps;
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            1,
        ));
        let second = &Rewards::slash_history(7)[1];
        assert_eq!(second.chain_epoch, 5);
        assert!(second.applied_bps > first_bps);
    });
}

#[test]
fn slash_history_migration_is_batched_across_blocks() {
    // Codex P1: the v0→v1 SlashHistory rewrite must not walk the whole map
    // in a single upgrade block. Tests use a 2-key batch so five accounts
    // take three hooks to finish.
    new_test_ext().execute_with(|| {
        use codec::Encode;
        use frame_support::storage::unhashed;
        use frame_support::traits::{Hooks, StorageVersion};
        use frame_support::weights::Weight;

        StorageVersion::new(0).put::<Rewards>();
        for account in 1u64..=5 {
            let old: BoundedVec<crate::LegacySlashRecord, ConstU32<4>> =
                BoundedVec::try_from(vec![crate::LegacySlashRecord {
                    reason: SlashReason::AuditFailure,
                    amount: 10,
                    applied_bps: 1_000,
                    epoch: 3,
                }])
                .expect("one record fits");
            let key = crate::SlashHistory::<Test>::hashed_key_for(account);
            unhashed::put_raw(&key, &old.encode());
        }

        let _ = <Rewards as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(StorageVersion::get::<Rewards>(), StorageVersion::new(0));

        let _ = <Rewards as Hooks<u64>>::on_initialize(1);
        assert_eq!(StorageVersion::get::<Rewards>(), StorageVersion::new(0));

        let _ = <Rewards as Hooks<u64>>::on_initialize(2);
        assert_eq!(StorageVersion::get::<Rewards>(), StorageVersion::new(1));

        for account in 1u64..=5 {
            let history = Rewards::slash_history(account);
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].epoch, 3);
            assert_eq!(history[0].chain_epoch, u32::MAX);
            assert_eq!(history[0].amount, 10);
        }
        assert_eq!(<Rewards as Hooks<u64>>::on_initialize(3), Weight::zero());
    });
}

#[test]
fn slash_migrates_legacy_history_on_access() {
    // Codex P1: a slash against an account the batch walker has not yet
    // reached must rewrite that account's 4-field history, not decode-fail
    // into an empty default and drop prior escalation records.
    new_test_ext().execute_with(|| {
        use codec::Encode;
        use frame_support::storage::unhashed;
        use frame_support::traits::StorageVersion;

        StorageVersion::new(0).put::<Rewards>();
        let old: BoundedVec<crate::LegacySlashRecord, ConstU32<4>> =
            BoundedVec::try_from(vec![crate::LegacySlashRecord {
                reason: SlashReason::AuditFailure,
                amount: 10,
                applied_bps: 1_000,
                epoch: 3,
            }])
            .expect("one record fits");
        unhashed::put_raw(
            &crate::SlashHistory::<Test>::hashed_key_for(7u64),
            &old.encode(),
        );

        fund_backed_reward(7, 10_000);
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            4,
        ));

        let history = Rewards::slash_history(7);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].epoch, 3);
        assert_eq!(history[0].chain_epoch, u32::MAX);
        assert_eq!(history[0].amount, 10);
        assert_eq!(history[1].epoch, 4);
    });
}

#[test]
fn legacy_slash_records_do_not_escalate_in_the_genesis_window() {
    // Codex P1: chain_epoch=0 is still inside the 10-epoch window at
    // genesis. Migrated records must use a sentinel that recent_slash
    // ignores, so the first post-upgrade offence is not max-escalated.
    new_test_ext().execute_with(|| {
        use codec::Encode;
        use frame_support::storage::unhashed;
        use frame_support::traits::StorageVersion;

        StorageVersion::new(0).put::<Rewards>();
        set_chain_epoch(0);
        let old: BoundedVec<crate::LegacySlashRecord, ConstU32<4>> =
            BoundedVec::try_from(vec![crate::LegacySlashRecord {
                reason: SlashReason::AuditFailure,
                amount: 10,
                applied_bps: 1_000,
                epoch: 3,
            }])
            .expect("one record fits");
        unhashed::put_raw(
            &crate::SlashHistory::<Test>::hashed_key_for(7u64),
            &old.encode(),
        );
        fund_backed_reward(7, 10_000);
        fund_backed_reward(8, 10_000);
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            8,
            SlashReason::AuditFailure,
            4,
        ));
        let baseline = Rewards::slash_history(8)[0].applied_bps;
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            4,
        ));
        let history = Rewards::slash_history(7);
        assert_eq!(history[0].chain_epoch, u32::MAX);
        assert_eq!(history[1].applied_bps, baseline);
    });
}

#[test]
fn slash_escalation_resets_after_chain_epoch_window() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        set_chain_epoch(1);
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            1,
        ));
        let first_bps = Rewards::slash_history(7)[0].applied_bps;
        set_chain_epoch(1 + 11);
        assert_ok!(Rewards::slash_account(
            RuntimeOrigin::root(),
            7,
            SlashReason::AuditFailure,
            2,
        ));
        assert_eq!(Rewards::slash_history(7)[1].applied_bps, first_bps);
    });
}

#[test]
fn reputation_is_batch_size_independent() {
    // HIGH-1 regression: reputation must not depend on how the permissionless
    // settlement caller batches the epoch — the same worker must reach the
    // same reputation whether settled in a full batch or one at a time.
    let rep_together = new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 1, 128, 60, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        Rewards::reputation_scores(10)
    });

    let rep_alone = new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 1, 128, 60, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            1,
        ));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            1,
        ));
        Rewards::reputation_scores(10)
    });

    assert_eq!(
        rep_alone, rep_together,
        "reputation must not depend on settlement batch size"
    );
}

#[test]
fn commitment_for_settled_epoch_does_not_draw_escrow_or_record() {
    // LOW-6 regression: a verified commitment that lands after its epoch
    // finished settling can never be paid (the pool is gone). It must not
    // record a contribution nor draw task escrow, which would burn funding
    // with no possible recipient.
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert!(Rewards::settled_epoch(1));
        let escrow_after = TaskRegistry::task_reward_escrow(task);

        // A late-verifying commitment for the now-settled epoch.
        note_commitment(task, 1, 20, 1, 256, 90, false);

        assert!(Rewards::epoch_contributions(1, 20).is_none());
        assert_eq!(Rewards::epoch_reward_pool(1), 0);
        assert_eq!(TaskRegistry::task_reward_escrow(task), escrow_after);
    });
}

#[test]
fn overflow_of_sketch_tasks_marks_contribution_unsettleable() {
    // LOW-5 + Codex P2 regression: when a worker's distinct V2 sketch tasks
    // exceed MaxSketchTasksPerEpochWorker (16), the overflow must be recorded
    // and the whole contribution EXCLUDED from payout (an untracked sketch
    // task's round-finalized gate cannot be verified) — but the honest worker
    // is NOT slashed for overflowing.
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        // 17 distinct V2 tasks in one epoch: 16 tracked + 1 overflowed.
        // Small per-task budget so 17 tasks fit within CREATOR's genesis
        // balance.
        let mut tasks = Vec::new();
        for _ in 0..17 {
            tasks.push(create_funded_task(10_000));
        }
        for task in &tasks {
            note_commitment(*task, 1, 7, 0, 256, 90, true);
        }

        assert_eq!(Rewards::epoch_sketch_tasks(1, 7).len(), 16);
        assert!(Rewards::epoch_sketch_tasks_overflow(1, 7));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // No slash: the overflow is a capacity boundary, not a withheld
        // sketch (Codex P2).
        assert_eq!(Rewards::slash_count(7), 0);
        // And no payout: the unverifiable contribution is excluded, so the
        // funded balance is untouched.
        assert_eq!(Rewards::reward_balances(7), 10_000);
    });
}

#[test]
fn settlement_watermark_is_per_epoch_not_global() {
    // Spec 23 regression: task training epochs are independent counters, so
    // the old global monotonic LastSettledEpoch treated every epoch below
    // the highest-ever-settled as done — permanently stranding a newly
    // created task's contributions whose escrow was already burned.
    new_test_ext().execute_with(|| {
        let mature = create_funded_task(100_000);
        note_commitment(mature, 50, 10, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            50,
            8,
        ));
        assert!(Rewards::reward_balances(10) > 0);
        assert!(Rewards::settled_epoch(50));

        // A fresh task starts at epoch 1 — well below the settled epoch 50.
        let fresh = create_funded_task(100_000);
        note_commitment(fresh, 1, 20, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert!(
            Rewards::reward_balances(20) > 0,
            "the new task's epoch-1 workers must still be payable"
        );
        // Re-settling a settled epoch remains a no-op.
        let paid = Rewards::reward_balances(20);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(20), paid);
    });
}

#[test]
fn second_task_at_same_training_epoch_still_records_after_first_settles() {
    // Codex P1: settling task A's epoch 1 must not make task B's epoch 1
    // commitments hit the settled-epoch early return.
    new_test_ext().execute_with(|| {
        let task_a = create_funded_task(100_000);
        note_commitment(task_a, 1, 10, 0, 256, 90, false);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert!(Rewards::settled_epoch(1));
        assert!(Rewards::task_epoch_settled(task_a, 1));

        let task_b = create_funded_task(100_000);
        note_commitment(task_b, 1, 20, 0, 256, 90, false);
        assert!(Rewards::epoch_contributions(1, 20).is_some());
        assert!(!Rewards::settled_epoch(1));
        assert!(!Rewards::task_epoch_settled(task_b, 1));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert!(Rewards::reward_balances(20) > 0);
        assert!(Rewards::task_epoch_settled(task_b, 1));
        // The already-settled task still cannot record a late commitment.
        let escrow = TaskRegistry::task_reward_escrow(task_a);
        note_commitment(task_a, 1, 11, 0, 256, 90, false);
        assert!(Rewards::epoch_contributions(1, 11).is_none());
        assert_eq!(TaskRegistry::task_reward_escrow(task_a), escrow);
    });
}

#[test]
fn legacy_sketch_report_cannot_clobber_chain_verified_status() {
    // Spec 23 regression: bonding an aggregator is permissionless, so the
    // legacy V2.0 report must not be able to downgrade a chain-verified
    // worker into a slash (nor whitewash a failed one).
    new_test_ext().execute_with(|| {
        const AGGREGATOR: u64 = 99;
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(AGGREGATOR),
            None
        ));
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, true);
        mark_round_finalized(task, 1);
        Rewards::note_epoch_sketch_verified(task, 1, &10);

        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(AGGREGATOR),
                task,
                1,
                10,
                SketchVerificationStatus::SketchMismatch,
            ),
            crate::Error::<Test>::SketchStatusChainVerified,
        );
        assert_eq!(
            Rewards::epoch_sketch_status((task, 1, 10)),
            Some(SketchVerificationStatus::Verified)
        );

        // A report without a tracked task contribution is rejected instead of
        // leaving an orphan value outside every bounded cleanup index.
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(AGGREGATOR),
                task,
                1,
                20,
                SketchVerificationStatus::SketchMismatch,
            ),
            crate::Error::<Test>::ContributionNotTracked,
        );
    });
}

#[test]
fn legacy_sketch_report_requires_round_leader_and_live_round() {
    // An unrelated bonded aggregator must not whitewash a worker that never
    // opened its sketch (nor slash an honest one): only the live round
    // leader the aggregation pallet authorizes may report.
    new_test_ext().execute_with(|| {
        const LEADER: u64 = 98;
        const MALLORY: u64 = 99;
        for who in [LEADER, MALLORY] {
            assert_ok!(TaskRegistry::bond_aggregator(
                RuntimeOrigin::signed(who),
                None
            ));
        }
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        note_commitment(task, 1, 10, 0, 256, 90, true);
        set_legacy_sketch_reporter(task, 1, 7, LEADER);
        set_legacy_sketch_reporter(task, 1, 10, LEADER);

        for (worker, status) in [
            (7, SketchVerificationStatus::Verified),
            (10, SketchVerificationStatus::SketchMismatch),
        ] {
            assert_noop!(
                Rewards::record_epoch_sketch_status(
                    RuntimeOrigin::signed(MALLORY),
                    task,
                    1,
                    worker,
                    status,
                ),
                crate::Error::<Test>::NotLegacySketchReporter,
            );
        }
        // No authorization source at all (e.g. a V2.1 worker outside the
        // verified opening set) fails closed.
        note_commitment(task, 1, 11, 0, 256, 90, true);
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(LEADER),
                task,
                1,
                11,
                SketchVerificationStatus::Verified,
            ),
            crate::Error::<Test>::NotLegacySketchReporter,
        );
        assert!(Rewards::epoch_sketch_status((task, 1, 7)).is_none());
        assert!(Rewards::epoch_sketch_status((task, 1, 10)).is_none());
        assert!(Rewards::epoch_sketch_status((task, 1, 11)).is_none());

        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(LEADER),
            task,
            1,
            10,
            SketchVerificationStatus::Verified,
        ));

        // Statuses freeze once the round is terminal, even for the leader.
        mark_round_finalized(task, 1);
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(LEADER),
                task,
                1,
                7,
                SketchVerificationStatus::Verified,
            ),
            crate::Error::<Test>::SketchRoundTerminal,
        );

        let task_b = create_funded_task(100_000);
        note_commitment(task_b, 1, 7, 0, 256, 90, true);
        set_legacy_sketch_reporter(task_b, 1, 7, LEADER);
        mark_round_terminal_failure(task_b, 1);
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(LEADER),
                task_b,
                1,
                7,
                SketchVerificationStatus::SketchMismatch,
            ),
            crate::Error::<Test>::SketchRoundTerminal,
        );

        // At settlement the unreported worker is still slashed for the
        // missing opening; the leader-verified one is paid.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::MissingSketchOpening
        );
        assert_eq!(Rewards::slash_count(10), 0);
    });
}

#[test]
fn settlement_reads_round_loss_from_provider() {
    new_test_ext().execute_with(|| {
        // Two V2 workers on two tasks in the same epoch; only task A has a
        // committee loss report. Both rounds finalized + sketch-verified.
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 10, 0, 256, 90, true);
        note_commitment(task_b, 1, 20, 0, 256, 90, true);
        mark_round_finalized(task_a, 1);
        mark_round_finalized(task_b, 1);
        Rewards::note_epoch_sketch_verified(task_a, 1, &10);
        Rewards::note_epoch_sketch_verified(task_b, 1, &20);
        // Task A's round worsened validation loss; task B is neutral.
        set_round_loss(task_a, 1, -800);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Aligned work on a harmful round is discounted; neutral is the base.
        assert!(
            Rewards::reward_balances(10) < Rewards::reward_balances(20),
            "loss-delta discount missing: {} >= {}",
            Rewards::reward_balances(10),
            Rewards::reward_balances(20)
        );
    });
}

#[test]
fn sketch_status_is_per_task_and_clean_task_still_settles() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, true);
        note_commitment(task_b, 1, 7, 0, 256, 90, true);
        mark_round_finalized(task_a, 1);
        mark_round_finalized(task_b, 1);

        // Only task A opened and verified on chain. Task B must fail on its
        // own key and cannot inherit A's Verified latch.
        Rewards::note_epoch_sketch_verified(task_a, 1, &7);
        assert_eq!(
            Rewards::epoch_sketch_status((task_a, 1, 7)),
            Some(SketchVerificationStatus::Verified),
        );
        assert!(Rewards::epoch_sketch_status((task_b, 1, 7)).is_none());

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::MissingSketchOpening,
        );
        // The slash applies to the account, but task A's clean contribution
        // is still paid on top of the post-slash balance.
        assert!(Rewards::reward_balances(7) > 9_000);
    });
}

#[test]
fn audit_failure_is_per_task_and_clean_sibling_task_still_settles() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task_a = create_funded_task(100_000);
        let task_b = create_funded_task(100_000);
        note_commitment(task_a, 1, 7, 0, 256, 90, false);
        note_commitment(task_b, 1, 7, 0, 256, 90, false);

        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_b, 1, &7, false);
        assert!(!Rewards::epoch_audit_failures((task_a, 1, 7)));
        assert!(Rewards::epoch_audit_failures((task_b, 1, 7)));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::AuditFailure,
        );
        // Task A was not failed by task B's verdict and still receives its
        // clean share after the account-level audit slash.
        assert!(Rewards::reward_balances(7) > 9_000);
    });
}

#[test]
fn sybil_split_does_not_increase_total_reward() {
    // The same total samples/steps/commitments split across two identities
    // must never pay more than one identity (concave sqrt utility +
    // per-commitment sample cap + per-commitment pool funding).
    let merged_total = {
        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let task = create_funded_task(100_000);
            note_commitment(task, 1, 10, 0, 2_000, 100, false);
            note_commitment(task, 1, 10, 1, 2_000, 100, false);
            assert_ok!(Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::root(),
                1,
                8,
            ));
            Rewards::reward_balances(10)
        })
    };

    let split_total = {
        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let task = create_funded_task(100_000);
            note_commitment(task, 1, 11, 0, 2_000, 100, false);
            note_commitment(task, 1, 12, 1, 2_000, 100, false);
            assert_ok!(Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::root(),
                1,
                8,
            ));
            Rewards::reward_balances(11) + Rewards::reward_balances(12)
        })
    };

    assert!(merged_total > 0);
    assert!(
        split_total <= merged_total,
        "sybil split must not pay more: split {split_total} > merged {merged_total}"
    );
}

// ---------- Property tests (spec 14) ----------

mod props {
    use super::*;
    use crate::apply_slash;
    use proptest::prelude::*;

    fn arb_score() -> impl Strategy<Value = ContributionScore<u64>> {
        (
            1u64..=64,
            0u32..=100_000,
            0u32..=100_000,
            0u32..=1_000,
            0u32..=64,
            0u32..=10_000,
            0u32..=32,
            0u32..=32,
            0u16..=10_000,
            -5_000i32..=5_000,
        )
            .prop_map(
                |(
                    account,
                    total_samples,
                    total_steps,
                    commitment_count,
                    shard_coverage,
                    quality_score,
                    audit_passes,
                    audit_failures,
                    reliability_bps,
                    loss_delta_milli,
                )| ContributionScore {
                    account,
                    total_samples,
                    total_steps,
                    commitment_count,
                    shard_coverage,
                    quality_score,
                    audit_passes,
                    audit_failures,
                    reliability_bps,
                    loss_delta_milli,
                    alignment_bps: 10_000,
                },
            )
    }

    fn arb_reason() -> impl Strategy<Value = SlashReason> {
        prop_oneof![
            Just(SlashReason::AuditFailure),
            Just(SlashReason::ByzantineGradient),
            Just(SlashReason::MalformedProof),
            Just(SlashReason::Inactivity),
            Just(SlashReason::SketchMismatch),
            Just(SlashReason::PayloadInconsistency),
            Just(SlashReason::MissingSketchOpening),
        ]
    }

    proptest! {
        /// Weight normalization: for arbitrary contribution sets, the
        /// Perbill weights sum to at most 1.0 (from_rational rounds down).
        #[test]
        fn weights_sum_to_at_most_one(scores in proptest::collection::vec(arb_score(), 1..12)) {
            let weights = contribution_weights(&scores, MAX_LOSS_DELTA);
            prop_assert_eq!(weights.len(), scores.len());
            let sum: u64 = weights.iter().map(|(_, w)| w.deconstruct() as u64).sum();
            prop_assert!(
                sum <= sp_runtime::Perbill::one().deconstruct() as u64,
                "weights sum {} exceeds 1.0", sum
            );
        }

        /// Reward conservation: paying `pool * w_i` (integer floor) for any
        /// weight vector never exceeds the funded pool.
        #[test]
        fn payouts_never_exceed_pool(
            scores in proptest::collection::vec(arb_score(), 1..12),
            pool in 0u128..=u64::MAX as u128,
        ) {
            let weights = contribution_weights(&scores, MAX_LOSS_DELTA);
            let one = sp_runtime::Perbill::one().deconstruct() as u128;
            let paid: u128 = weights
                .iter()
                .map(|(_, w)| pool.saturating_mul(w.deconstruct() as u128) / one)
                .sum();
            prop_assert!(paid <= pool, "paid {} out of pool {}", paid, pool);
        }

        /// Slash accounting: the slashed amount and the remainder always
        /// reconstruct the original balance, and the applied fraction is
        /// monotone in the number of prior offences (capped at 80%).
        #[test]
        fn slash_accounting_holds(
            balance in 0u128..=u128::MAX / 10_000,
            reason in arb_reason(),
            offences in 0u32..=100,
        ) {
            let outcome = apply_slash(balance, &reason, offences);
            prop_assert_eq!(
                outcome.remaining_balance + outcome.slashed_amount,
                balance
            );
            prop_assert!(outcome.applied_bps <= 8_000);
            let repeat = apply_slash(balance, &reason, offences + 1);
            prop_assert!(repeat.applied_bps >= outcome.applied_bps);
            prop_assert!(repeat.slashed_amount >= outcome.slashed_amount);
        }
    }
}

// ---------- Epoch reward settlement tests ----------

#[test]
fn settle_epoch_rewards_distributes_to_contributors() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 10, 1, 192, 80, false);
        note_commitment(task, 1, 20, 0, 96, 55, false);

        // Each verified commitment drew BaseRewardPerCommitment from escrow.
        assert_eq!(Rewards::epoch_reward_pool(1), 300);
        assert_eq!(TaskRegistry::task_reward_escrow(task), 100_000 - 300);

        // Settlement is a permissionless crank: any signed account may call.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));

        // Worker 10 contributed more samples, steps, and shard coverage.
        assert!(Rewards::reward_balances(10) > Rewards::reward_balances(20));
        assert!(Rewards::reward_balances(10) > 0);
        assert!(Rewards::reward_balances(20) > 0);
        // Conservation: total payout never exceeds what escrow funded.
        assert!(Rewards::reward_balances(10).saturating_add(Rewards::reward_balances(20)) <= 300);

        // Last settled epoch updated; pool storage reclaimed.
        assert_eq!(Rewards::last_settled_epoch(), 1);
        assert_eq!(Rewards::epoch_reward_pool(1), 0);
    });
}

#[test]
fn reward_pool_is_capped_by_task_escrow() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(200);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 1, 256, 90, false);
        note_commitment(task, 1, 30, 2, 256, 90, false);

        assert_eq!(Rewards::epoch_reward_pool(1), 200);
        assert_eq!(TaskRegistry::task_reward_escrow(task), 0);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));

        let total: u128 = [10u64, 20, 30]
            .iter()
            .map(|w| Rewards::reward_balances(*w))
            .sum();
        assert!(total <= 200, "payout {total} exceeds funded pool");
        assert_eq!(Rewards::reward_balances(30), 0);
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn a_legacy_partial_budget_never_creates_full_contribution_credit() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(200);
        assert_eq!(TaskRegistry::draw_task_reward(task, &REWARD_FUNDER, 50), 50);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 1, 256, 90, false);
        assert_eq!(Rewards::epoch_reward_pool(1), 100);
        assert_eq!(TaskRegistry::task_reward_escrow(task), 50);
        assert!(!crate::EpochContributions::<Test>::contains_key(1, 20));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8
        ));
        assert_eq!(Rewards::reward_balances(20), 0);
        assert!(Rewards::reward_balances(10) <= 100);
    });
}

#[test]
fn settle_epoch_slashes_failed_audits_and_excludes_rewards() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        fund_backed_reward(8, 1_000);

        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        note_commitment(task, 1, 8, 1, 128, 60, false);

        // The audit committee resolved worker 7's audit as failed; fl-pow
        // notifies the rewards pallet through the same observer wiring.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task, 1, &7, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::AuditFailure
        );
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(Rewards::reward_balances(8) > 1_000);
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn settle_epoch_requires_v2_sketch_verification_before_reward() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        // The round finalized, but no sketch status was ever reported: the
        // status gate (not the round gate) is what slashes here.
        mark_round_finalized(task, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::MissingSketchOpening
        );
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
    });
}

#[test]
fn settle_epoch_rewards_v2_verified_sketch_contributor() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);

        // Legacy sketch statuses are reported by the round's bonded leader,
        // not Root, and only while the round is still live.
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        set_legacy_sketch_reporter(task, 1, 7, 9);
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(11),
                task,
                1,
                7,
                SketchVerificationStatus::Verified,
            ),
            crate::Error::<Test>::NotBondedAggregator,
        );
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            task,
            1,
            7,
            SketchVerificationStatus::Verified,
        ));
        // Both settlement gates must hold: the aggregation round for the
        // epoch is Finalized AND the sketch status is Verified.
        mark_round_finalized(task, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert!(Rewards::reward_balances(7) > 0);
        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::epoch_sketch_tasks(1, 7).is_empty());
        assert!(Rewards::epoch_sketch_status((task, 1, 7)).is_none());
    });
}

#[test]
fn settle_epoch_defers_v2_contribution_until_round_is_terminal() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        // The contribution's V2 task is tracked for the epoch.
        assert_eq!(Rewards::epoch_sketch_tasks(1, 7).to_vec(), vec![task]);

        // Even a Verified sketch status must NOT settle while the epoch's
        // aggregation round never reached Finalized: there is no accountable
        // on-chain aggregate behind the epoch.
        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        set_legacy_sketch_reporter(task, 1, 7, 9);
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            task,
            1,
            7,
            SketchVerificationStatus::Verified,
        ));

        let pot_before = Rewards::reward_pot_balance();
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Missing aggregation finality is infrastructure still in progress,
        // not evidence of a missing worker opening. Preserve all state for a
        // later permissionless crank and do not touch stake/rewards.
        assert_eq!(Rewards::slash_count(7), 0);
        assert_eq!(Rewards::reward_balances(7), 10_000);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
        assert!(!Rewards::settled_epoch(1));
        assert!(Rewards::has_unsettled_task_rewards(task));
        assert_eq!(Rewards::reward_pot_balance(), pot_before);

        // Once the same chain fact becomes terminal Finalized, the already
        // verified sketch can settle normally without a synthetic penalty.
        mark_round_finalized(task, 1);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::reward_balances(7) > 10_000);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert_eq!(Rewards::last_settled_epoch(), 1);
        assert!(!Rewards::has_unsettled_task_rewards(task));
    });
}

#[test]
fn terminal_round_failure_withholds_v2_reward_without_worker_slash() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        let burned_before = Rewards::total_rewards_burned();
        mark_round_terminal_failure(task, 1);
        System::set_block_number(1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::slash_history(7).is_empty());
        assert_eq!(Rewards::reward_balances(7), 10_000);
        assert_eq!(Rewards::pending_reward_balances(7), 0);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(Rewards::task_epoch_settled(task, 1));
        assert!(Rewards::settled_epoch(1));
        assert!(!Rewards::has_unsettled_task_rewards(task));
        assert_eq!(Rewards::epoch_reward_pool(1), 0);
        assert_eq!(Rewards::total_rewards_burned(), burned_before + 100);
        assert!(System::events().iter().any(|record| {
            matches!(
                record.event,
                RuntimeEvent::Rewards(crate::Event::AuditContributionWithheld {
                    task_id,
                    epoch: 1,
                    account: 7,
                }) if task_id == task
            )
        }));
    });
}

#[test]
fn terminal_round_failure_withholds_only_its_task_component() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let failed_task = create_funded_task(100_000);
        let clean_task = create_funded_task(100_000);
        note_commitment(failed_task, 1, 7, 0, 256, 90, true);
        note_commitment(clean_task, 1, 7, 0, 256, 90, false);
        mark_round_terminal_failure(failed_task, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));

        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::reward_balances(7) > 10_000);
        assert!(Rewards::reward_balances(7) <= 10_100);
        assert!(Rewards::task_epoch_settled(failed_task, 1));
        assert!(Rewards::task_epoch_settled(clean_task, 1));
        assert!(!Rewards::has_unsettled_task_rewards(failed_task));
        assert!(!Rewards::has_unsettled_task_rewards(clean_task));
    });
}

#[test]
fn round_finalized_gate_applies_per_task_and_spares_v1_contributions() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        // Worker 7: V2 contribution on a task whose round never finalizes.
        // Worker 8: plain V1 contribution in the same epoch.
        let v2_task = create_funded_task(100_000);
        note_commitment(v2_task, 1, 7, 0, 256, 90, true);
        note_commitment(v2_task, 1, 8, 1, 128, 60, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // The pending V2 contributor is deferred without fault attribution;
        // the V1-style contributor (requires_sketch = false) can still settle
        // in the same bounded crank.
        assert_eq!(Rewards::slash_count(7), 0);
        assert_eq!(Rewards::reward_balances(7), 10_000);
        assert!(Rewards::epoch_contributions(1, 7).is_some());
        assert_eq!(Rewards::slash_count(8), 0);
        assert!(Rewards::reward_balances(8) > 0);
        assert!(!Rewards::settled_epoch(1));
    });
}

#[test]
fn settle_epoch_slashes_v2_sketch_mismatch() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);

        assert_ok!(TaskRegistry::bond_aggregator(
            RuntimeOrigin::signed(9),
            None
        ));
        set_legacy_sketch_reporter(task, 1, 7, 9);
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            task,
            1,
            7,
            SketchVerificationStatus::SketchMismatch,
        ));
        mark_round_finalized(task, 1);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::SketchMismatch
        );
        assert_eq!(Rewards::reward_balances(7), 7_500);
    });
}

#[test]
fn settle_epoch_rewards_updates_reputation() {
    new_test_ext().execute_with(|| {
        // Give worker initial reputation.
        fund_backed_reward(10, 0);

        let initial_rep = Rewards::reputation_scores(10);
        assert_eq!(initial_rep, DEFAULT_REPUTATION);

        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 128, 60, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Neutral quality is the reliability factor (7_500), without a
        // maximum-performance denominator discount: EMA = 7_150.
        let updated_rep = Rewards::reputation_scores(10);
        assert_eq!(updated_rep, 7_150);
        assert!(updated_rep > DEFAULT_REPUTATION);
    });
}

#[test]
fn settle_epoch_rewards_skips_epoch_zero() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            0,
            8,
        ));
        assert_eq!(Rewards::last_settled_epoch(), 0);
    });
}

#[test]
fn settle_epoch_rewards_does_not_double_settle() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 128, 50, false);

        // Settle once.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        let first_balance = Rewards::reward_balances(10);
        assert!(first_balance > 0);

        // Settle again -- should not double-pay.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::reward_balances(10), first_balance);
    });
}

#[test]
fn settle_epoch_with_no_contributors_is_noop() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            4,
            8,
        ));
        assert_eq!(Rewards::last_settled_epoch(), 4);
    });
}

#[test]
fn epoch_observer_does_not_settle_rewards() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 128, 50, false);

        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);

        assert_eq!(Rewards::reward_balances(10), 0);
        assert_eq!(Rewards::last_settled_epoch(), 0);
        assert!(Rewards::epoch_contributions(1, 10).is_some());
    });
}

#[test]
fn settle_epoch_rewards_batch_processes_only_requested_limit() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        for worker in 10..13 {
            note_commitment(task, 1, worker, (worker - 10) as u16, 128, 50, false);
        }

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            1,
        ));

        let paid = (10..13)
            .filter(|worker| Rewards::reward_balances(*worker) > 0)
            .count();
        let remaining = (10..13)
            .filter(|worker| Rewards::epoch_contributions(1, *worker).is_some())
            .count();
        assert_eq!(paid, 1);
        assert_eq!(remaining, 2);
        assert_eq!(Rewards::last_settled_epoch(), 0);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn settlement_cursor_rotates_past_a_long_blocked_prefix() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        for worker in 10..16 {
            note_commitment(task, 1, worker, (worker - 10) as u16, 128, 50, false);
        }

        // Storage iteration is hash ordered, so derive the actual prefix and
        // block its first four workers. With a fixed `take(2)` scan the last
        // two ready workers would never be reached.
        let storage_order: Vec<u64> = crate::EpochContributions::<Test>::iter_prefix(1)
            .map(|(worker, _)| worker)
            .collect();
        assert_eq!(storage_order.len(), 6);
        let blocked = &storage_order[..4];
        let ready_tail = &storage_order[4..];
        for worker in blocked {
            pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::insert(1, worker, 1);
        }

        for expected_cursor_index in [1usize, 3, 5] {
            assert_eq!(take_audit_finality_queries(), 0);
            assert_ok!(Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::signed(99),
                1,
                2,
            ));
            assert_eq!(take_audit_finality_queries(), 2);
            assert_eq!(
                Rewards::epoch_settlement_cursor(1),
                Some(storage_order[expected_cursor_index]),
            );
        }

        assert!(
            ready_tail
                .iter()
                .all(|worker| Rewards::reward_balances(*worker) > 0)
        );
        assert!(
            blocked
                .iter()
                .all(|worker| Rewards::reward_balances(*worker) == 0)
        );
        assert!(!Rewards::settled_epoch(1));

        for worker in blocked {
            pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::remove(1, worker);
        }
        // The cursor currently points at the removed tail entry. The next
        // call has no suffix entries, wraps within the same two-entry budget,
        // and pays the beginning of the formerly blocked prefix.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            2,
        ));
        assert_eq!(take_audit_finality_queries(), 2);
        assert_eq!(Rewards::epoch_settlement_cursor(1), Some(storage_order[1]),);
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            2,
        ));
        assert_eq!(take_audit_finality_queries(), 2);

        assert!(
            storage_order
                .iter()
                .all(|worker| Rewards::reward_balances(*worker) > 0)
        );
        assert!(Rewards::settled_epoch(1));
        assert_eq!(Rewards::epoch_settlement_cursor(1), None);
    });
}

#[test]
fn settlement_cursor_wrap_does_not_duplicate_entries_below_the_call_limit() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 128, 50, false);
        note_commitment(task, 1, 11, 1, 128, 50, false);
        let storage_order: Vec<u64> = crate::EpochContributions::<Test>::iter_prefix(1)
            .map(|(worker, _)| worker)
            .collect();
        for worker in &storage_order {
            pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::insert(1, worker, 1);
        }

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            1,
        ));
        assert_eq!(take_audit_finality_queries(), 1);
        assert_eq!(Rewards::epoch_settlement_cursor(1), Some(storage_order[0]),);

        // The suffix contains one entry and the wrapped prefix contains one.
        // Even though the requested bound is eight, neither may be revisited.
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(take_audit_finality_queries(), 2);
        assert_eq!(Rewards::epoch_settlement_cursor(1), Some(storage_order[0]),);

        for worker in &storage_order {
            pallet_fl_pow::UnresolvedAuditsByEpochWorker::<Test>::remove(1, worker);
        }
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(take_audit_finality_queries(), 2);
        for worker in storage_order {
            let paid = Rewards::reward_balances(worker);
            assert!(paid > 0 && paid <= 100, "worker was paid more than once");
        }
        assert!(Rewards::settled_epoch(1));
    });
}

#[test]
fn unsettled_task_reward_epoch_count_tracks_first_touch_and_settlement() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);

        note_commitment(task, 1, 10, 0, 128, 50, false);
        note_commitment(task, 1, 20, 1, 128, 50, false);
        assert_eq!(Rewards::unsettled_reward_epochs_by_task(task), 1);
        assert!(Rewards::has_unsettled_task_rewards(task));

        note_commitment(task, 2, 10, 0, 128, 50, false);
        assert_eq!(Rewards::unsettled_reward_epochs_by_task(task), 2);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert_eq!(Rewards::unsettled_reward_epochs_by_task(task), 1);
        assert!(Rewards::has_unsettled_task_rewards(task));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            2,
            8,
        ));
        assert_eq!(Rewards::unsettled_reward_epochs_by_task(task), 0);
        assert!(!Rewards::has_unsettled_task_rewards(task));
        assert!(!crate::UnsettledRewardEpochsByTask::<Test>::contains_key(
            task
        ));
    });
}

#[test]
fn touched_task_cleanup_is_batched_across_settle_calls() {
    // Codex P1: draining the last contribution used to walk every
    // EpochTouchedTasks key and clear_prefix(u32::MAX). Bound that walk
    // to the settle batch size so a later call finishes the remainder.
    new_test_ext().execute_with(|| {
        let tasks: Vec<u64> = (0..3).map(|_| create_funded_task(100_000)).collect();
        for (index, task) in tasks.iter().enumerate() {
            note_commitment(*task, 1, 10 + index as u64, 0, 128, 50, false);
        }

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            2,
        ));
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            2,
        ));
        assert_eq!(Rewards::last_settled_epoch(), 0);
        let remaining = crate::EpochTouchedTasks::<Test>::iter_prefix(1).count();
        assert_eq!(remaining, 1);
        assert_eq!(
            tasks
                .iter()
                .filter(|task| Rewards::task_epoch_settled(**task, 1))
                .count(),
            2
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            2,
        ));
        assert_eq!(Rewards::last_settled_epoch(), 1);
        assert!(
            crate::EpochTouchedTasks::<Test>::iter_prefix(1)
                .next()
                .is_none()
        );
        for task in tasks {
            assert!(Rewards::task_epoch_settled(task, 1));
        }
    });
}

#[test]
fn note_epoch_sketch_verified_settles_v21_contributor_without_aggregator_report() {
    // M3 (spec 12): the on-chain openings + sketch check write Verified
    // directly (via the aggregation pallet's SketchStatusNotifier runtime
    // adapter) — no bonded-aggregator record_epoch_sketch_status needed.
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        mark_round_finalized(task, 1);

        Rewards::note_epoch_sketch_verified(task, 1, &7);
        // Idempotent: a second report is a no-op.
        Rewards::note_epoch_sketch_verified(task, 1, &7);
        assert_eq!(
            Rewards::epoch_sketch_status((task, 1, 7)),
            Some(SketchVerificationStatus::Verified),
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert!(Rewards::reward_balances(7) > 0);
        assert_eq!(Rewards::slash_count(7), 0);
    });
}

// --- S5: the performance term carries per-worker information ------------

#[test]
fn a_free_rider_earns_less_than_a_full_magnitude_worker() {
    // THE property P4/S5 exists for (docs/FLPOW_SECURITY.md G5). Both
    // workers did identical *reported* work — same samples, steps,
    // commitments, shard coverage, quality, audit record — and sit in the
    // same round, so they carry the same committee-median loss delta.
    //
    // Before S5 that made them indistinguishable, and submitting a
    // well-formed near-zero update paid exactly as well as real training.
    // The only thing separating them here is the leave-one-out alignment.
    let mut honest = base_score(1, 512, 200, 3, 2, 9_500);
    let mut free_rider = base_score(2, 512, 200, 3, 2, 9_500);
    honest.loss_delta_milli = 800;
    free_rider.loss_delta_milli = 800; // identical round signal
    honest.alignment_bps = 10_000; // pulled with the cohort, full magnitude
    free_rider.alignment_bps = 200; // correctly directed, ~nothing behind it

    let honest_factor = crate::quality_factor_bps(&honest, MAX_LOSS_DELTA);
    let free_rider_factor = crate::quality_factor_bps(&free_rider, MAX_LOSS_DELTA);
    assert!(
        honest_factor > free_rider_factor,
        "free-rider {free_rider_factor} must earn less than honest {honest_factor}",
    );

    let weights = contribution_weights(&[honest, free_rider], MAX_LOSS_DELTA);
    let honest_weight = weights.iter().find(|(a, _)| *a == 1).unwrap().1;
    let free_rider_weight = weights.iter().find(|(a, _)| *a == 2).unwrap().1;
    assert!(
        honest_weight > free_rider_weight,
        "expected honest {honest_weight:?} > free-rider {free_rider_weight:?}",
    );
}

#[test]
fn a_poisoning_worker_is_penalised_not_merely_unrewarded() {
    // Negative alignment must INVERT the round bonus, not just zero it —
    // otherwise pulling against the consensus is priced the same as idling,
    // and there is no gradient discouraging it.
    let mut aligned = base_score(1, 512, 200, 3, 2, 9_500);
    let mut idle = base_score(2, 512, 200, 3, 2, 9_500);
    let mut poisoner = base_score(3, 512, 200, 3, 2, 9_500);
    for score in [&mut aligned, &mut idle, &mut poisoner] {
        score.loss_delta_milli = 800;
    }
    aligned.alignment_bps = 10_000;
    idle.alignment_bps = 0;
    poisoner.alignment_bps = -10_000;

    let factor = |score: &ContributionScore<u64>| crate::quality_factor_bps(score, MAX_LOSS_DELTA);
    assert!(factor(&aligned) > factor(&idle));
    assert!(
        factor(&idle) > factor(&poisoner),
        "poisoning must cost more than idling",
    );
}

#[test]
fn neutral_alignment_reproduces_the_pre_s5_weighting() {
    // The rollout property: a chain with no alignment source wired (the
    // provider returns None -> settlement fills 10_000) must weight exactly
    // as it did before S5, so enabling the signal is the only thing that
    // changes payouts.
    let mut score = base_score(1, 512, 200, 3, 2, 9_500);
    score.loss_delta_milli = 800;
    score.alignment_bps = 10_000;

    // Pre-S5 the perf term was `10_000 + clipped * 6_000 / max_delta` with
    // no alignment factor; with alignment at full scale the product is the
    // same number.
    let with_alignment = crate::quality_factor_bps(&score, MAX_LOSS_DELTA);
    let mut doubled = score.clone();
    doubled.alignment_bps = 20_000; // clamped back to 10_000 internally
    assert_eq!(
        crate::quality_factor_bps(&doubled, MAX_LOSS_DELTA),
        with_alignment
    );
}

#[test]
fn worker_bond_stays_slashable_until_contribution_and_audit_resolve() {
    use flchain_task_registry::WORKER_RESERVE_ID;
    use frame_support::traits::NamedReservableCurrency;
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        flchain_task_registry::UnbondingDelay::<Test>::put(10u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            48,
            2_500,
            9_500,
            3
        ));
        let task = create_funded_task(1_000);
        note_commitment(task, 1, 7, 0, 256, 90, false);
        assert!(Rewards::has_unsettled_contributions(&7));
        // State left by FL-PoW's delayed-selection queue (covered in fl-pow).
        flchain_fl_pow::PendingSelectionsByEpochWorker::<Test>::insert(1, 7, 1);
        flchain_fl_pow::OpenAuditWorkByWorker::<Test>::insert(7, 1);
        assert!(FlPow::has_open_audit_work(&7));

        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(7)));
        System::set_block_number(System::block_number() + 11);
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(7)),
            flchain_task_registry::Error::<Test>::WorkerLiabilityOutstanding
        );
        assert!(Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7) > 0);

        // Settlement waits for the open audit, so neither gate is bypassed.
        let _ = Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(99), 1, 8);
        assert!(Rewards::has_unsettled_contributions(&7));
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(7)),
            flchain_task_registry::Error::<Test>::WorkerLiabilityOutstanding
        );
    });
}

#[test]
fn worker_unbond_claim_succeeds_after_settlement() {
    use flchain_task_registry::WORKER_RESERVE_ID;
    use frame_support::traits::NamedReservableCurrency;
    new_test_ext().execute_with(|| {
        System::set_block_number(10);
        flchain_task_registry::UnbondingDelay::<Test>::put(10u64);
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            48,
            2_500,
            9_500,
            3
        ));
        let task = create_funded_task(1_000);
        for (worker, shard) in [(7, 0), (8, 1), (9, 2)] {
            note_commitment(task, 1, worker, shard, 256, 90, false);
        }
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(7)));
        System::set_block_number(System::block_number() + 11);
        assert_noop!(
            TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(7)),
            flchain_task_registry::Error::<Test>::WorkerLiabilityOutstanding
        );
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::signed(99),
            1,
            8,
        ));
        assert!(!Rewards::has_unsettled_contributions(&7));
        assert_eq!(Rewards::unsettled_epochs_by_worker(8), 0);
        assert_ok!(TaskRegistry::claim_unbonded_worker(RuntimeOrigin::signed(
            7
        )));
        assert_eq!(Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7), 0);
    });
}

#[test]
fn neutral_quality_pays_full_reliable_base_reward() {
    let mut score = base_score(7, 256, 50, 1, 1, 10_000);
    score.reliability_bps = 10_000;
    score.loss_delta_milli = 0;
    score.audit_failures = 0;
    assert_eq!(crate::quality_factor_bps(&score, MAX_LOSS_DELTA), 10_000);
    score.loss_delta_milli = MAX_LOSS_DELTA as i32;
    score.alignment_bps = 10_000;
    assert_eq!(crate::quality_factor_bps(&score, MAX_LOSS_DELTA), 10_000);
    score.alignment_bps = 0;
    assert!(crate::quality_factor_bps(&score, MAX_LOSS_DELTA) < 10_000);
}

#[test]
fn missing_reveal_shares_failure_escalation_without_recording_fraud() {
    use frame_support::traits::NamedReservableCurrency;
    use pallet_task_registry::WORKER_RESERVE_ID;
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            16,
            1_000,
            9_900,
            1
        ));
        assert!(<Rewards as FlPowObserver<u64>>::on_audit_reveal_missed(
            1, &7
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7),
            900
        );
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(123, 2, &7, false);
        assert_eq!(Rewards::slash_count(7), 2);
        let after_failure = Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7);
        assert!(<Rewards as FlPowObserver<u64>>::on_audit_reveal_missed(
            3, &7
        ));
        assert_eq!(Rewards::slash_count(7), 3);
        assert_eq!(
            Balances::reserved_balance_named(&WORKER_RESERVE_ID, &7),
            after_failure - Perbill::from_percent(15) * after_failure
        );
        assert!(FlPow::audit_results(123).is_empty());
        assert_eq!(
            Rewards::reputation_of(&7),
            DEFAULT_REPUTATION.saturating_sub(6_000)
        );
    });
}

#[test]
fn neutral_reliable_settlement_does_not_burn_base_funding() {
    new_test_ext().execute_with(|| {
        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(7),
            16,
            1_000,
            9_900,
            1
        ));
        pallet_task_registry::WorkerCapabilities::<Test>::mutate(7, |worker| {
            worker.as_mut().unwrap().reliability_bps = 10_000;
        });
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 50, false);
        let burned = Rewards::total_rewards_burned();
        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert_eq!(Rewards::reward_balances(7), 100);
        assert_eq!(Rewards::total_rewards_burned(), burned);
        assert_eq!(Rewards::reward_pot_balance(), Rewards::backed_liability());
    });
}

#[test]
fn overflow_cannot_evade_sketch_failure_slash() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let tasks: Vec<u64> = (0..17).map(|_| create_funded_task(10_000)).collect();
        for task in &tasks {
            note_commitment(*task, 1, 7, 0, 256, 50, true);
        }
        assert!(Rewards::epoch_worker_tasks_overflow(1, 7));
        assert!(Rewards::epoch_sketch_tasks_overflow(1, 7));

        for task in &tasks[..16] {
            mark_round_finalized(*task, 1);
            Rewards::note_epoch_sketch_verified(*task, 1, &7);
        }
        // Overwrite one tracked task with a 30% PayloadInconsistency failure.
        crate::EpochSketchStatus::<Test>::insert(
            (tasks[0], 1, 7),
            SketchVerificationStatus::PayloadInconsistency,
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        let history = Rewards::slash_history(7);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].reason, SlashReason::PayloadInconsistency);
        assert_eq!(history[0].applied_bps, 3_000);
        // 30% slashed from 10_000 backed balance and 0 payout for the overflowed epoch.
        assert_eq!(Rewards::reward_balances(7), 7_000);
    });
}

#[test]
fn sketch_overflow_with_audit_failure_fails_closed_at_max_severity() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let tasks: Vec<u64> = (0..17).map(|_| create_funded_task(10_000)).collect();
        for task in &tasks {
            note_commitment(*task, 1, 7, 0, 256, 50, true);
        }
        for task in &tasks[..16] {
            mark_round_finalized(*task, 1);
            Rewards::note_epoch_sketch_verified(*task, 1, &7);
        }
        crate::EpochSketchStatus::<Test>::insert(
            (tasks[0], 1, 7),
            SketchVerificationStatus::SketchMismatch,
        );
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(tasks[1], 1, &7, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        let history = Rewards::slash_history(7);
        assert_eq!(history[0].reason, SlashReason::SketchMismatch);
        assert_eq!(history[0].applied_bps, 2_500);
        // 25% slashed, zero payout despite clean sibling tasks.
        assert_eq!(Rewards::reward_balances(7), 7_500);
    });
}

#[test]
fn audit_failure_cannot_downgrade_higher_severity_sketch_slash() {
    new_test_ext().execute_with(|| {
        fund_backed_reward(7, 10_000);
        let task_a = create_funded_task(10_000);
        let task_b = create_funded_task(10_000);
        note_commitment(task_a, 1, 7, 0, 256, 50, true);
        note_commitment(task_b, 1, 7, 0, 256, 50, true);
        mark_round_finalized(task_a, 1);
        mark_round_finalized(task_b, 1);
        Rewards::note_epoch_sketch_verified(task_a, 1, &7);
        crate::EpochSketchStatus::<Test>::insert(
            (task_b, 1, 7),
            SketchVerificationStatus::PayloadInconsistency,
        );
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert_eq!(Rewards::slash_count(7), 1);
        let history = Rewards::slash_history(7);
        assert_eq!(history[0].reason, SlashReason::PayloadInconsistency);
        assert_eq!(history[0].applied_bps, 3_000);
        assert_eq!(Rewards::reward_balances(7), 7_000);

        // Late duplicate audit verdict for task_a must stay idempotent.
        <Rewards as FlPowObserver<u64>>::on_audit_resolved(task_a, 1, &7, false);
        assert_eq!(Rewards::slash_count(7), 1);
    });
}

#[test]
fn on_verified_commitment_ignores_epoch_zero_without_drawing_escrow() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(10_000);
        let escrow_before = TaskRegistry::task_reward_escrow(task);
        note_commitment(task, 0, 7, 0, 256, 50, false);

        assert_eq!(TaskRegistry::task_reward_escrow(task), escrow_before);
        assert!(Rewards::epoch_contributions(0, 7).is_none());
        assert_eq!(Rewards::epoch_reward_pool(0), 0);
        assert!(!Rewards::has_unsettled_contributions(&7));
    });
}

#[test]
fn empty_eligible_settlement_clears_settlement_cursor() {
    new_test_ext().execute_with(|| {
        let task = create_funded_task(10_000);
        note_commitment(task, 1, 7, 0, 256, 50, false);
        <Rewards as FlPowObserver<u64>>::on_audit_inconclusive(task, 1, &7);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8
        ));
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert!(crate::EpochSettlementCursor::<Test>::get(1).is_none());
        assert!(Rewards::settled_epoch(1));
    });
}
