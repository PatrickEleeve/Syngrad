use crate as flchain_dpos;

use frame_support::{assert_noop, assert_ok, construct_runtime, derive_impl, traits::ConstU32};
use sp_runtime::BuildStorage;

use crate::{delegate_for_slot, elect_delegates, DelegateCandidate, EpochObserver};

type Block = frame_system::mocking::MockBlock<Test>;

/// Test-local observer that records epoch notifications in a thread-local.
pub struct MockEpochObserver;

frame_support::parameter_types! {
    pub static ObservedEpochs: Vec<u32> = Vec::new();
}

impl EpochObserver for MockEpochObserver {
    fn on_new_epoch(epoch: u32) {
        ObservedEpochs::mutate(|v| v.push(epoch));
    }
}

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
    type BlocksPerEpoch = ConstU32<10>;
    type EpochObservers = MockEpochObserver;
}

fn new_test_ext() -> sp_io::TestExternalities {
    ObservedEpochs::mutate(|v| v.clear());
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage")
        .into()
}

fn new_test_ext_with_candidates(
    candidates: Vec<DelegateCandidate<u64>>,
) -> sp_io::TestExternalities {
    ObservedEpochs::mutate(|v| v.clear());
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    crate::GenesisConfig::<Test> { candidates }
        .assimilate_storage(&mut storage)
        .expect("dpos genesis config");
    storage.into()
}

/// Advance the chain to block `n`, calling `on_initialize` for each block.
fn run_to_block(n: u64) {
    while frame_system::Pallet::<Test>::block_number() < n {
        let next = frame_system::Pallet::<Test>::block_number() + 1;
        frame_system::Pallet::<Test>::set_block_number(next);
        <Dpos as frame_support::traits::Hooks<u64>>::on_initialize(next);
    }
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
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(2),
            100,
            9_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(3),
            250,
            1_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(4),
            80,
            9_900
        ));

        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));

        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![3, 2, 1]);
        assert_eq!(Dpos::delegate_for_slot(4), Some(2));
    });
}

#[test]
fn delegations_boost_candidate_effective_stake() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(2),
            120,
            7_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(3),
            90,
            9_000
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(10), 1, 200));
        assert_eq!(Dpos::delegated_stake(1), 200);

        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));
        assert_eq!(Dpos::active_delegates().into_inner(), vec![1, 2, 3]);
    });
}

#[test]
fn redelegation_moves_effective_stake_between_candidates() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(2),
            100,
            7_000
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 1, 75));
        assert_eq!(Dpos::delegated_stake(1), 75);
        assert_eq!(Dpos::delegated_stake(2), 0);

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 2, 50));
        assert_eq!(Dpos::delegated_stake(1), 0);
        assert_eq!(Dpos::delegated_stake(2), 50);
        assert_eq!(
            Dpos::delegation_of(9),
            Some(crate::Delegation {
                delegate_id: 2,
                amount: 50,
            })
        );
    });
}

#[test]
fn undelegate_removes_support() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));
        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(5), 1, 40));
        assert_eq!(Dpos::delegated_stake(1), 40);

        assert_ok!(Dpos::undelegate(RuntimeOrigin::signed(5)));
        assert_eq!(Dpos::delegated_stake(1), 0);
        assert_eq!(Dpos::delegation_of(5), None);
    });
}

#[test]
fn delegation_requires_registered_candidate_and_no_self_delegate() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));

        assert_noop!(
            Dpos::delegate(RuntimeOrigin::signed(2), 9, 25),
            crate::Error::<Test>::TargetNotCandidate
        );
        assert_noop!(
            Dpos::delegate(RuntimeOrigin::signed(1), 1, 25),
            crate::Error::<Test>::SelfDelegationNotAllowed
        );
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

#[test]
fn genesis_config_seeds_active_delegates() {
    new_test_ext_with_candidates(vec![
        DelegateCandidate {
            delegate_id: 1,
            stake: 50,
            reputation: 8_000,
        },
        DelegateCandidate {
            delegate_id: 2,
            stake: 125,
            reputation: 4_000,
        },
        DelegateCandidate {
            delegate_id: 3,
            stake: 90,
            reputation: 9_000,
        },
    ])
    .execute_with(|| {
        assert_eq!(Dpos::candidate_count(), 3);
        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![2, 3, 1]);
    });
}

// ---------- Epoch lifecycle tests ----------

#[test]
fn epoch_changes_at_correct_block() {
    new_test_ext().execute_with(|| {
        // BlocksPerEpoch = 10, epoch starts at block 0.
        assert_eq!(Dpos::current_epoch(), 0);
        assert_eq!(Dpos::epoch_start_block(), 0);

        // Blocks 1-9: no epoch change.
        run_to_block(9);
        assert_eq!(Dpos::current_epoch(), 0);

        // Block 10: epoch boundary crossed.
        run_to_block(10);
        assert_eq!(Dpos::current_epoch(), 1);
        assert_eq!(Dpos::epoch_start_block(), 10);

        // Block 19: still epoch 1.
        run_to_block(19);
        assert_eq!(Dpos::current_epoch(), 1);

        // Block 20: epoch 2.
        run_to_block(20);
        assert_eq!(Dpos::current_epoch(), 2);
        assert_eq!(Dpos::epoch_start_block(), 20);
    });
}

#[test]
fn epoch_transition_triggers_election() {
    new_test_ext().execute_with(|| {
        // Register candidates.
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(2),
            200,
            5_000
        ));

        assert_eq!(Dpos::election_round(), 0);
        assert!(Dpos::active_delegates().is_empty());

        // Advance to epoch boundary.
        run_to_block(10);

        // Election should have run.
        assert_eq!(Dpos::election_round(), 1);
        let delegates = Dpos::active_delegates();
        assert_eq!(delegates.len(), 2);
        // Account 2 has higher stake, should be first.
        assert_eq!(delegates[0], 2);
        assert_eq!(delegates[1], 1);
    });
}

#[test]
fn epoch_observers_are_called() {
    new_test_ext().execute_with(|| {
        assert!(ObservedEpochs::get().is_empty());

        // Epoch 1 at block 10.
        run_to_block(10);
        assert_eq!(ObservedEpochs::get(), vec![1]);

        // Epoch 2 at block 20.
        run_to_block(20);
        assert_eq!(ObservedEpochs::get(), vec![1, 2]);

        // Epoch 3 at block 30.
        run_to_block(30);
        assert_eq!(ObservedEpochs::get(), vec![1, 2, 3]);
    });
}

#[test]
fn epoch_changed_event_is_emitted() {
    new_test_ext().execute_with(|| {
        run_to_block(10);

        let events = frame_system::Pallet::<Test>::events();
        let epoch_changed_events: Vec<_> = events
            .iter()
            .filter(|e| {
                matches!(
                    e.event,
                    RuntimeEvent::Dpos(crate::Event::EpochChanged { .. })
                )
            })
            .collect();
        assert_eq!(epoch_changed_events.len(), 1);
    });
}

#[test]
fn no_epoch_change_before_boundary() {
    new_test_ext().execute_with(|| {
        run_to_block(9);
        assert_eq!(Dpos::current_epoch(), 0);
        assert!(ObservedEpochs::get().is_empty());
    });
}

#[test]
fn tuple_epoch_observer_calls_both() {
    // Verify the tuple implementation works by testing the trait directly.
    struct ObserverA;
    struct ObserverB;

    frame_support::parameter_types! {
        pub static CalledA: bool = false;
        pub static CalledB: bool = false;
    }

    impl EpochObserver for ObserverA {
        fn on_new_epoch(_epoch: u32) {
            CalledA::set(true);
        }
    }
    impl EpochObserver for ObserverB {
        fn on_new_epoch(_epoch: u32) {
            CalledB::set(true);
        }
    }

    CalledA::set(false);
    CalledB::set(false);
    <(ObserverA, ObserverB) as EpochObserver>::on_new_epoch(1);
    assert!(CalledA::get());
    assert!(CalledB::get());
}
