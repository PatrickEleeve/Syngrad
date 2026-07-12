use crate as flchain_rewards;

use flchain_fl_pow as pallet_fl_pow;
use flchain_task_registry as pallet_task_registry;
use frame_support::{
    BoundedVec, assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU16, ConstU32, ConstU64, ConstU128},
};
use sp_runtime::BuildStorage;
use sp_runtime::Perbill;

use crate::{
    ContributionScore, DEFAULT_REPUTATION, SketchVerificationStatus, SlashReason,
    approximate_shapley_weights,
};
use pallet_fl_pow::FlPowObserver;
use pallet_task_registry::{CreateTaskParams, VerificationProfile};

type Block = frame_system::mocking::MockBlock<Test>;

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
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<true>;
    type Currency = Balances;
    type MinWorkerBond = ConstU128<1_000>;
    type MinAggregatorBond = ConstU128<5_000>;
    type MaxCheckpointCidLen = ConstU32<96>;
    // Low floor so the reward-conservation tests can under-fund a task.
    type MinTaskRewardBudget = ConstU128<100>;
    type MaxAggregators = ConstU32<8>;
    type RoundLeaderTimeoutBlocks = ConstU32<10>;
}

parameter_types! {
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
}

/// Mock audit committee (unused by these tests, required by fl-pow Config).
pub struct TestCommittee;
impl pallet_fl_pow::AuditCommitteeProvider<u64> for TestCommittee {
    fn is_member(who: &u64) -> bool {
        matches!(who, 90 | 91 | 92)
    }
    fn member_count() -> u32 {
        3
    }
}

impl pallet_fl_pow::Config for Test {
    type MaxProofBytes = ConstU32<512>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<16>;
    type MinTrainSteps = ConstU32<50>;
    type MaxTrainSteps = ConstU32<500>;
    type BlockTimeMs = ConstU64<3_000>;
    type TargetRoundTimeMs = ConstU64<30_000>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
    type MinDpSigmaQuantized = ConstU64<0>;
    type AllowInsecureDemoParams = ConstBool<true>;
    type WeightInfo = ();
    type AuditEntropyDelayBlocks = ConstU32<1>;
    type CommitmentObserver = Rewards;
    type AuditCommittee = TestCommittee;
    type MaxAuditVotes = ConstU32<8>;
    type PruneRetentionEpochs = ConstU32<2>;
}

std::thread_local! {
    /// (task_id, epoch) pairs whose aggregation round the mock treats as
    /// `Finalized` (what flchain-aggregation's `FinalizedEpochRounds` index
    /// answers in the real runtime).
    static FINALIZED_ROUNDS: std::cell::RefCell<std::collections::BTreeSet<(u64, u32)>> =
        std::cell::RefCell::new(std::collections::BTreeSet::new());
}

/// Mock of the aggregation pallet's round-finalized settlement gate.
pub struct TestRoundFinalized;
impl crate::RoundFinalizedProvider for TestRoundFinalized {
    fn is_finalized(task_id: u64, epoch: u32) -> bool {
        FINALIZED_ROUNDS.with(|set| set.borrow().contains(&(task_id, epoch)))
    }
}

/// Mark the aggregation round for (task, epoch) as `Finalized` in the mock.
fn mark_round_finalized(task_id: u64, epoch: u32) {
    FINALIZED_ROUNDS.with(|set| {
        set.borrow_mut().insert((task_id, epoch));
    });
}

impl crate::Config for Test {
    type MaxRewardRecipients = ConstU32<8>;
    type MaxSlashHistory = ConstU32<4>;
    type Currency = Balances;
    type BaseRewardPerCommitment = ConstU128<100>;
    type RoundFinalized = TestRoundFinalized;
}

fn new_test_ext() -> sp_io::TestExternalities {
    FINALIZED_ROUNDS.with(|set| set.borrow_mut().clear());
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

/// Create a funded V1 task and return its id.
fn create_funded_task(reward_budget: u128) -> u64 {
    let task_id = TaskRegistry::next_task_id();
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        CreateTaskParams {
            epoch: 1,
            model_name: BoundedVec::try_from(b"reward-test".to_vec()).expect("model name"),
            parameter_count: 1_000,
            num_shards: 4,
            model_hash: [1u8; 32],
            min_train_steps: 10,
            crt_primes: BoundedVec::try_from(vec![59, 61, 67, 71]).expect("crt primes"),
            verification_profile: VerificationProfile::V1Norm,
            sketch_config: None,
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

#[test]
fn slashing_escalates_and_tracks_history() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));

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

#[test]
fn shapley_weights_prioritize_high_value_contributors() {
    let weights = approximate_shapley_weights(&[
        ContributionScore {
            account: 1u64,
            total_samples: 512,
            total_steps: 200,
            commitment_count: 3,
            shard_coverage: 2,
            quality_score: 9_500,
        },
        ContributionScore {
            account: 2u64,
            total_samples: 128,
            total_steps: 80,
            commitment_count: 1,
            shard_coverage: 1,
            quality_score: 8_500,
        },
    ]);

    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
}

#[test]
fn shapley_weights_reward_unique_shard_coverage() {
    let weights = approximate_shapley_weights(&[
        ContributionScore {
            account: 1u64,
            total_samples: 256,
            total_steps: 120,
            commitment_count: 2,
            shard_coverage: 2,
            quality_score: 9_000,
        },
        ContributionScore {
            account: 2u64,
            total_samples: 256,
            total_steps: 120,
            commitment_count: 2,
            shard_coverage: 1,
            quality_score: 9_000,
        },
    ]);

    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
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
        // Escrow only covers 1.5 commitments at 100 units each.
        let task = create_funded_task(150);
        note_commitment(task, 1, 10, 0, 256, 90, false);
        note_commitment(task, 1, 20, 1, 256, 90, false);
        note_commitment(task, 1, 30, 2, 256, 90, false);

        // Draws: 100, then the remaining 50, then nothing.
        assert_eq!(Rewards::epoch_reward_pool(1), 150);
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
        assert!(total <= 150, "payout {total} exceeds funded pool");
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn settle_epoch_slashes_failed_audits_and_excludes_rewards() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 8, 1_000));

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
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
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
        // Both settlement gates must hold: the aggregation round for the
        // epoch is Finalized AND the sketch status is Verified.
        mark_round_finalized(task, 1);

        // Sketch statuses are reported by bonded aggregators, not Root.
        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9), None));
        assert_noop!(
            Rewards::record_epoch_sketch_status(
                RuntimeOrigin::signed(11),
                1,
                7,
                SketchVerificationStatus::Verified,
            ),
            crate::Error::<Test>::NotBondedAggregator,
        );
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            1,
            7,
            SketchVerificationStatus::Verified,
        ));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        assert!(Rewards::reward_balances(7) > 0);
        assert_eq!(Rewards::slash_count(7), 0);
        assert!(Rewards::epoch_sketch_tasks(1, 7).is_empty());
        assert!(Rewards::epoch_sketch_status(1, 7).is_none());
    });
}

#[test]
fn settle_epoch_slashes_v2_contribution_when_round_not_finalized() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        // The contribution's V2 task is tracked for the epoch.
        assert_eq!(Rewards::epoch_sketch_tasks(1, 7).to_vec(), vec![task]);

        // Even a Verified sketch status must NOT settle while the epoch's
        // aggregation round never reached Finalized: there is no accountable
        // on-chain aggregate behind the epoch.
        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9), None));
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            1,
            7,
            SketchVerificationStatus::Verified,
        ));

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Treated exactly like a missing sketch verification.
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::MissingSketchOpening
        );
        assert_eq!(Rewards::reward_balances(7), 9_000);
        assert!(Rewards::epoch_contributions(1, 7).is_none());
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn round_finalized_gate_applies_per_task_and_spares_v1_contributions() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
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

        // V2 contributor slashed by the round gate; V1-style contributor
        // (requires_sketch = false) settles normally.
        assert_eq!(Rewards::slash_count(7), 1);
        assert_eq!(
            Rewards::slash_history(7)[0].reason,
            SlashReason::MissingSketchOpening
        );
        assert_eq!(Rewards::slash_count(8), 0);
        assert!(Rewards::reward_balances(8) > 0);
    });
}

#[test]
fn settle_epoch_slashes_v2_sketch_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        mark_round_finalized(task, 1);

        assert_ok!(TaskRegistry::bond_aggregator(RuntimeOrigin::signed(9), None));
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::signed(9),
            1,
            7,
            SketchVerificationStatus::SketchMismatch,
        ));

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
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 10, 0));

        let initial_rep = Rewards::reputation_scores(10);

        let task = create_funded_task(100_000);
        note_commitment(task, 1, 10, 0, 128, 60, false);

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Reputation should have been updated (increased or at least maintained).
        let updated_rep = Rewards::reputation_scores(10);
        assert!(updated_rep >= initial_rep);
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
fn note_epoch_sketch_verified_settles_v21_contributor_without_aggregator_report() {
    // M3 (spec 12): the on-chain openings + sketch check write Verified
    // directly (via the aggregation pallet's SketchStatusNotifier runtime
    // adapter) — no bonded-aggregator record_epoch_sketch_status needed.
    new_test_ext().execute_with(|| {
        let task = create_funded_task(100_000);
        note_commitment(task, 1, 7, 0, 256, 90, true);
        mark_round_finalized(task, 1);

        Rewards::note_epoch_sketch_verified(1, &7);
        // Idempotent: a second report is a no-op.
        Rewards::note_epoch_sketch_verified(1, &7);
        assert_eq!(
            Rewards::epoch_sketch_status(1, 7),
            Some(SketchVerificationStatus::Verified),
        );

        assert_ok!(Rewards::settle_epoch_rewards_batch(RuntimeOrigin::root(), 1, 8));
        assert!(Rewards::reward_balances(7) > 0);
        assert_eq!(Rewards::slash_count(7), 0);
    });
}
