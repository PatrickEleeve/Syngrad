use crate as flchain_rewards;

use flchain_fl_pow as pallet_fl_pow;
use flchain_task_registry as pallet_task_registry;
use frame_support::{
    BoundedVec, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU16, ConstU32, ConstU64, ConstU128},
};
use sp_runtime::BuildStorage;
use sp_runtime::Perbill;

use crate::{
    ContributionScore, DEFAULT_REPUTATION, RewardRecipient, SketchVerificationStatus, SlashReason,
    approximate_shapley_weights,
};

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
}

parameter_types! {
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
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
}

impl crate::Config for Test {
    type MaxRewardRecipients = ConstU32<8>;
    type MaxSlashHistory = ConstU32<4>;
    type Currency = Balances;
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
    storage.into()
}

type ProofBlob = BoundedVec<u8, ConstU32<512>>;

fn bounded(bytes: &[u8]) -> ProofBlob {
    BoundedVec::try_from(bytes.to_vec()).expect("bounded proof bytes")
}

fn make_verified_commitment(
    worker: u64,
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    num_samples: u32,
    num_steps: u32,
    norm: u128,
) -> pallet_fl_pow::GradientCommitmentData<u64, ProofBlob> {
    let auxiliary = pallet_fl_pow::AuxiliaryCommitmentPayloadData {
        value: bounded(&[1]),
        invert_blinding: false,
        square_proof: pallet_fl_pow::SquareProofPayloadData {
            root_commitment: bounded(&[1]),
            t_root: bounded(&[1]),
            t_consistency: bounded(&[1]),
            z_w: bounded(&[1]),
            z_r: bounded(&[1]),
        },
    };
    let mod_proof = pallet_fl_pow::ModProofPayloadData {
        claimed_value: norm,
        shard_prime: 59,
        shard_residue: (norm % 59) as u64,
        commitment_t: bounded(&[1]),
        response_zk: bounded(&[1]),
        response_zr: bounded(&[1]),
    };

    pallet_fl_pow::GradientCommitmentData {
        worker,
        task_id,
        shard_index,
        epoch,
        gradient_commitment: pallet_fl_pow::IntegerCommitmentPayloadData {
            value: bounded(&[1]),
        },
        range_proof: pallet_fl_pow::RangeProofPayloadData {
            claimed_value: norm,
            lower: core::array::from_fn(|_| auxiliary.clone()),
            upper: core::array::from_fn(|_| auxiliary.clone()),
        },
        public_mod_proof: mod_proof.clone(),
        mod_proof,
        gradient_norm_quantized: norm,
        num_samples,
        num_steps,
        dp_sigma_quantized: 800_000,
        dp_noise_commitment: [0u8; 32],
        vrf_output: pallet_fl_pow::VrfOutputData::default(),
        submitted_at: 0,
        model_hash: [0u8; 32],
        verification_profile: pallet_task_registry::VerificationProfile::V1Norm,
        update_root: [0u8; 32],
        masked_payload_hash: [0u8; 32],
        params_id: [0u8; 32],
    }
}

#[test]
fn reward_distribution_updates_balances_and_reputation() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 1, 1_000));

        let recipients = BoundedVec::try_from(vec![
            RewardRecipient {
                account: 1,
                amount: 250,
                contribution_score: 9_000,
            },
            RewardRecipient {
                account: 2,
                amount: 500,
                contribution_score: 8_000,
            },
        ])
        .expect("bounded vec");

        assert_ok!(Rewards::distribute_rewards(
            RuntimeOrigin::root(),
            recipients
        ));

        assert_eq!(Rewards::reward_balances(1), 1_250);
        assert_eq!(Rewards::reward_balances(2), 500);
        assert!(Rewards::reputation_scores(1) > DEFAULT_REPUTATION);
        assert!(Rewards::reputation_scores(2) >= 7_300);
    });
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
        let commitments = vec![
            make_verified_commitment(10, 0, 1, 0, 256, 90, 1_000),
            make_verified_commitment(10, 0, 1, 1, 192, 80, 1_050),
            make_verified_commitment(20, 0, 1, 0, 96, 55, 1_400),
        ];
        for commitment in commitments {
            assert_ok!(Rewards::record_epoch_contribution(
                RuntimeOrigin::root(),
                commitment.epoch,
                commitment.worker,
                commitment.num_samples,
                commitment.num_steps,
                1,
                10_000,
            ));
        }

        assert_ok!(Rewards::settle_epoch_rewards_batch(
            RuntimeOrigin::root(),
            1,
            8,
        ));

        // Worker 10 contributed more samples, steps, and shard coverage.
        assert!(Rewards::reward_balances(10) > Rewards::reward_balances(20));
        assert!(Rewards::reward_balances(10) > 0);
        assert!(Rewards::reward_balances(20) > 0);
        assert!(Rewards::reward_balances(10).saturating_add(Rewards::reward_balances(20)) <= 300);

        // Last settled epoch updated.
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn settle_epoch_slashes_failed_audits_and_excludes_rewards() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 8, 1_000));

        let commitments = vec![
            make_verified_commitment(7, 0, 1, 0, 256, 90, 1_000),
            make_verified_commitment(8, 0, 1, 1, 128, 60, 1_100),
        ];
        for commitment in commitments {
            assert_ok!(Rewards::record_epoch_contribution(
                RuntimeOrigin::root(),
                commitment.epoch,
                commitment.worker,
                commitment.num_samples,
                commitment.num_steps,
                1,
                10_000,
            ));
        }
        assert_ok!(Rewards::record_epoch_audit_failure(
            RuntimeOrigin::root(),
            1,
            7,
        ));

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
        assert_eq!(Rewards::reward_balances(8), 1_100);
        assert_eq!(Rewards::last_settled_epoch(), 1);
    });
}

#[test]
fn settle_epoch_requires_v2_sketch_verification_before_reward() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        assert_ok!(Rewards::record_epoch_v2_contribution(
            RuntimeOrigin::root(),
            1,
            7,
            256,
            90,
            1,
            10_000,
        ));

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
        assert_ok!(Rewards::record_epoch_v2_contribution(
            RuntimeOrigin::root(),
            1,
            7,
            256,
            90,
            1,
            10_000,
        ));
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::root(),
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
        assert!(!Rewards::epoch_requires_sketch(1, 7));
        assert!(Rewards::epoch_sketch_status(1, 7).is_none());
    });
}

#[test]
fn settle_epoch_slashes_v2_sketch_mismatch() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::root(), 7, 10_000));
        assert_ok!(Rewards::record_epoch_v2_contribution(
            RuntimeOrigin::root(),
            1,
            7,
            256,
            90,
            1,
            10_000,
        ));
        assert_ok!(Rewards::record_epoch_sketch_status(
            RuntimeOrigin::root(),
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

        assert_ok!(Rewards::record_epoch_contribution(
            RuntimeOrigin::root(),
            1,
            10,
            128,
            60,
            1,
            10_000,
        ));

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
        assert_ok!(Rewards::record_epoch_commitment(
            RuntimeOrigin::root(),
            1,
            10,
        ));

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
        assert_ok!(Rewards::record_epoch_commitment(
            RuntimeOrigin::root(),
            1,
            10,
        ));

        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);

        assert_eq!(Rewards::reward_balances(10), 0);
        assert_eq!(Rewards::last_settled_epoch(), 0);
        assert!(Rewards::epoch_contributions(1, 10).is_some());
    });
}

#[test]
fn settle_epoch_rewards_batch_processes_only_requested_limit() {
    new_test_ext().execute_with(|| {
        for worker in 10..13 {
            assert_ok!(Rewards::record_epoch_commitment(
                RuntimeOrigin::root(),
                1,
                worker,
            ));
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
