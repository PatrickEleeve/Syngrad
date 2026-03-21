use crate as flchain_rewards;

use frame_support::{BoundedVec, assert_ok, construct_runtime, derive_impl, traits::ConstU32};
use sp_runtime::BuildStorage;

use crate::{
    ContributionScore, DEFAULT_REPUTATION, RewardRecipient, SlashReason,
    approximate_shapley_weights,
};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Rewards: flchain_rewards,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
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
            utility_gain: 800,
            num_samples: 256,
            audit_passed: true,
        },
        ContributionScore {
            account: 2u64,
            utility_gain: 300,
            num_samples: 64,
            audit_passed: true,
        },
    ]);

    assert_eq!(weights.len(), 2);
    assert!(weights[0].1 > weights[1].1);
}
