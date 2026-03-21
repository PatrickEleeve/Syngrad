use crate as flchain_dpos;

use frame_support::{assert_noop, assert_ok, construct_runtime, derive_impl, traits::ConstU32};
use sp_runtime::BuildStorage;

use crate::{DelegateCandidate, delegate_for_slot, elect_delegates};

type Block = frame_system::mocking::MockBlock<Test>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        Dpos: flchain_dpos,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
}

impl crate::Config for Test {
    type MaxCandidates = ConstU32<8>;
    type MaxActiveDelegates = ConstU32<3>;
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage")
        .into()
}

#[test]
fn election_prefers_stake_then_reputation() {
    let delegates = elect_delegates(
        &[
            DelegateCandidate {
                delegate_id: 1u64,
                stake: 10,
                reputation: 700,
            },
            DelegateCandidate {
                delegate_id: 2u64,
                stake: 10,
                reputation: 900,
            },
            DelegateCandidate {
                delegate_id: 3u64,
                stake: 30,
                reputation: 200,
            },
        ],
        2,
    );

    assert_eq!(delegates[0].delegate_id, 3);
    assert_eq!(delegates[1].delegate_id, 2);
}

#[test]
fn rotation_is_round_robin() {
    let delegates = vec![1u64, 2u64, 3u64];
    assert_eq!(delegate_for_slot(&delegates, 0), Some(1));
    assert_eq!(delegate_for_slot(&delegates, 4), Some(2));
}

#[test]
fn pallet_registers_and_elects_active_delegates() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(RuntimeOrigin::signed(1), 100, 8_000));
        assert_ok!(Dpos::register_candidate(RuntimeOrigin::signed(2), 100, 9_000));
        assert_ok!(Dpos::register_candidate(RuntimeOrigin::signed(3), 250, 1_000));
        assert_ok!(Dpos::register_candidate(RuntimeOrigin::signed(4), 80, 9_900));

        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));

        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![3, 2, 1]);
        assert_eq!(Dpos::delegate_for_slot(4), Some(2));
    });
}

#[test]
fn pallet_enforces_candidate_limit() {
    new_test_ext().execute_with(|| {
        for account in 1..=8u64 {
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::signed(account),
                account as u128 * 10,
                5_000,
            ));
        }

        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(9), 90, 5_000),
            crate::Error::<Test>::TooManyCandidates
        );
    });
}
