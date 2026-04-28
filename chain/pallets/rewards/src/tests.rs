use crate as flchain_rewards;

use flchain_fl_pow as pallet_fl_pow;
use flchain_task_registry as pallet_task_registry;
use frame_support::{
    assert_ok, construct_runtime, derive_impl, parameter_types, traits::{ConstU32, ConstU64}, BoundedVec,
};
use sp_runtime::BuildStorage;
use sp_runtime::Perbill;

use crate::{
    approximate_shapley_weights, ContributionScore, RewardRecipient, SlashReason,
    DEFAULT_REPUTATION,
};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        TaskRegistry: pallet_task_registry,
        FlPow: pallet_fl_pow,
        Rewards: flchain_rewards,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
}

impl pallet_task_registry::Config for Test {
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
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
}

impl crate::Config for Test {
    type MaxRewardRecipients = ConstU32<8>;
    type MaxSlashHistory = ConstU32<4>;
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage")
        .into()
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
        dp_noise_commitment: [0u8; 32],
        vrf_output: pallet_fl_pow::VrfOutputData::default(),
        submitted_at: 0,
        model_hash: [0u8; 32],
    }
}

#[test]
fn reward_distribution_updates_balances_and_reputation() {
    new_test_ext().execute_with(|| {
        assert_ok!(Rewards::fund_account(RuntimeOrigin::signed(1), 1_000));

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
        assert_ok!(Rewards::fund_account(RuntimeOrigin::signed(7), 10_000));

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
        let commitments = BoundedVec::try_from(vec![
            make_verified_commitment(10, 0, 1, 0, 256, 90, 1_000),
            make_verified_commitment(10, 0, 1, 1, 192, 80, 1_050),
            make_verified_commitment(20, 0, 1, 0, 96, 55, 1_400),
        ])
        .expect("bounded commitments");
        pallet_fl_pow::VerifiedCommitments::<Test>::insert(0, commitments);

        // Settle epoch 1 via the EpochObserver.
        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);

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
fn settle_epoch_rewards_updates_reputation() {
    new_test_ext().execute_with(|| {
        // Give worker initial reputation.
        assert_ok!(Rewards::fund_account(RuntimeOrigin::signed(10), 0));

        let initial_rep = Rewards::reputation_scores(10);

        pallet_fl_pow::VerifiedCommitments::<Test>::insert(
            0,
            BoundedVec::try_from(vec![make_verified_commitment(10, 0, 1, 0, 128, 60, 1_000)])
                .expect("bounded commitments"),
        );

        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);

        // Reputation should have been updated (increased or at least maintained).
        let updated_rep = Rewards::reputation_scores(10);
        assert!(updated_rep >= initial_rep);
    });
}

#[test]
fn settle_epoch_rewards_skips_epoch_zero() {
    new_test_ext().execute_with(|| {
        // Epoch 1 means settle epoch 0 -- which should be a no-op.
        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(1);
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
        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);
        let first_balance = Rewards::reward_balances(10);
        assert!(first_balance > 0);

        // Settle again -- should not double-pay.
        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(2);
        assert_eq!(Rewards::reward_balances(10), first_balance);
    });
}

#[test]
fn settle_epoch_with_no_contributors_is_noop() {
    new_test_ext().execute_with(|| {
        <Rewards as flchain_dpos::EpochObserver>::on_new_epoch(5);
        // Settles epoch 4 which has no contributors.
        assert_eq!(Rewards::last_settled_epoch(), 4);
    });
}
