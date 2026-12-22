use crate as flchain_dpos;

use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl,
    traits::{ConstU32, ConstU128, Currency, ReservableCurrency},
};
use sp_runtime::BuildStorage;

use crate::{DelegateCandidate, EpochObserver, delegate_for_slot, elect_delegates};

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
        Balances: pallet_balances,
        Dpos: flchain_dpos,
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
    type WeightInfo = ();
}

impl crate::Config for Test {
    type MaxCandidates = ConstU32<8>;
    type MaxActiveDelegates = ConstU32<3>;
    type MinCandidateStake = ConstU128<1>;
    // Every account counts as "has session keys" in the mock; the
    // key-filtered election path is covered by the runtime integration.
    type SessionKeyRegistered = frame_support::traits::Everything;
    type UnbondingDelayBlocks = ConstU32<20>;
    type MaxUnbondingChunks = ConstU32<4>;
    type MaxDelegationsPerCleanup = ConstU32<8>;
    type MaxPendingCleanupCandidates = ConstU32<4>;
    type EpochObservers = MockEpochObserver;
    type StakeCurrency = Balances;
    type WeightInfo = ();
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = ();
}

pub(crate) fn new_test_ext() -> sp_io::TestExternalities {
    ObservedEpochs::mutate(|v| v.clear());
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    pallet_balances::GenesisConfig::<Test> {
        balances: (1..=8u64).map(|account| (account, 1_000_000u128)).collect(),
        dev_accounts: None,
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis config");
    storage.into()
}

fn new_test_ext_with_candidates(
    candidates: Vec<DelegateCandidate<u64>>,
) -> sp_io::TestExternalities {
    ObservedEpochs::mutate(|v| v.clear());
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    pallet_balances::GenesisConfig::<Test> {
        balances: candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.delegate_id,
                    candidate.stake.saturating_add(1).max(1),
                )
            })
            .collect(),
        dev_accounts: None,
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis config");
    crate::GenesisConfig::<Test> { candidates }
        .assimilate_storage(&mut storage)
        .expect("dpos genesis config");
    storage.into()
}

fn set_stake(account: u64, total_stake: u128) {
    let _ =
        <Balances as Currency<u64>>::make_free_balance_be(&account, total_stake.saturating_add(1));
}

fn free_stake(account: u64) -> u128 {
    <Balances as Currency<u64>>::free_balance(&account)
}

fn locked_stake(account: u64) -> u128 {
    <Balances as ReservableCurrency<u64>>::reserved_balance(&account)
}

/// Advance the chain to block `n`, simulating the runtime's periodic
/// session rotation (period 10, like the former BlocksPerEpoch): at each
/// boundary pallet-session would call `new_session` (plan) then
/// `start_session` (activate) — the mock drives both directly.
fn run_to_block(n: u64) {
    while frame_system::Pallet::<Test>::block_number() < n {
        let next = frame_system::Pallet::<Test>::block_number() + 1;
        frame_system::Pallet::<Test>::set_block_number(next);
        if next.is_multiple_of(10) {
            let session = (next / 10) as u32;
            let _ = Dpos::plan_new_session(session);
            Dpos::do_start_session(session);
        }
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
        set_stake(10, 250);
        set_stake(11, 100);
        set_stake(12, 75);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            2,
            100,
            9_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            3,
            250,
            1_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            4,
            80,
            9_900
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(10), 3, 250));
        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(11), 2, 100));
        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(12), 1, 75));
        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));

        assert_eq!(Dpos::election_round(), 0);
        assert!(Dpos::active_delegates().is_empty());
        assert_eq!(
            Dpos::planned_delegates()
                .expect("planned delegates")
                .into_inner(),
            vec![3, 2, 1]
        );

        Dpos::do_start_session(1);
        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![3, 2, 1]);
        assert_eq!(Dpos::delegate_for_slot(4), Some(2));
    });
}

#[test]
fn delegations_boost_candidate_effective_stake() {
    new_test_ext().execute_with(|| {
        set_stake(10, 200);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            2,
            120,
            7_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            3,
            90,
            9_000
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(10), 1, 200));
        assert_eq!(Dpos::delegated_stake(1), 200);

        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));
        assert_eq!(
            Dpos::planned_delegates()
                .expect("planned delegates")
                .into_inner(),
            vec![1, 2, 3]
        );
        Dpos::do_start_session(1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![1, 2, 3]);
    });
}

#[test]
fn redelegation_moves_effective_stake_between_candidates() {
    new_test_ext().execute_with(|| {
        set_stake(9, 75);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            2,
            100,
            7_000
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 1, 75));
        assert_eq!(Dpos::delegated_stake(1), 75);
        assert_eq!(Dpos::delegated_stake(2), 0);
        assert_eq!(free_stake(9), 1);
        assert_eq!(locked_stake(9), 75);

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 2, 50));
        assert_eq!(Dpos::delegated_stake(1), 0);
        assert_eq!(Dpos::delegated_stake(2), 50);
        // The reduced 25 units stay reserved in the unbonding queue and only
        // release via withdraw_unbonded after the delay (20 blocks).
        assert_eq!(free_stake(9), 1);
        assert_eq!(locked_stake(9), 75);
        assert_noop!(
            Dpos::withdraw_unbonded(RuntimeOrigin::signed(9)),
            crate::Error::<Test>::NothingToWithdraw
        );
        run_to_block(25);
        assert_ok!(Dpos::withdraw_unbonded(RuntimeOrigin::signed(9)));
        assert_eq!(free_stake(9), 26);
        assert_eq!(locked_stake(9), 50);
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
        set_stake(5, 40);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));
        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(5), 1, 40));
        assert_eq!(Dpos::delegated_stake(1), 40);
        assert_eq!(free_stake(5), 1);
        assert_eq!(locked_stake(5), 40);

        assert_ok!(Dpos::undelegate(RuntimeOrigin::signed(5)));
        assert_eq!(Dpos::delegated_stake(1), 0);
        assert_eq!(Dpos::delegation_of(5), None);
        // Undelegated funds unbond over the delay instead of releasing
        // immediately (they stay slashable meanwhile).
        assert_eq!(free_stake(5), 1);
        assert_eq!(locked_stake(5), 40);
        run_to_block(25);
        assert_ok!(Dpos::withdraw_unbonded(RuntimeOrigin::signed(5)));
        assert_eq!(free_stake(5), 41);
        assert_eq!(locked_stake(5), 0);
    });
}

#[test]
fn delegate_requires_reservable_balance() {
    new_test_ext().execute_with(|| {
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));

        assert_noop!(
            Dpos::delegate(RuntimeOrigin::signed(42), 1, 40),
            crate::Error::<Test>::InsufficientStake
        );
        assert_eq!(Dpos::delegated_stake(1), 0);
        assert_eq!(Dpos::delegation_of(42), None);
        assert_eq!(locked_stake(42), 0);
    });
}

#[test]
fn duplicate_delegate_releases_old_reserved_stake() {
    new_test_ext().execute_with(|| {
        set_stake(9, 100);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 1, 80));
        assert_eq!(free_stake(9), 21);
        assert_eq!(locked_stake(9), 80);

        assert_ok!(Dpos::delegate(RuntimeOrigin::signed(9), 1, 30));
        assert_eq!(Dpos::delegated_stake(1), 30);
        // The 50-unit reduction unbonds over the delay.
        assert_eq!(free_stake(9), 21);
        assert_eq!(locked_stake(9), 80);
        run_to_block(25);
        assert_ok!(Dpos::withdraw_unbonded(RuntimeOrigin::signed(9)));
        assert_eq!(free_stake(9), 71);
        assert_eq!(locked_stake(9), 30);
    });
}

#[test]
fn delegation_requires_registered_candidate_and_no_self_delegate() {
    new_test_ext().execute_with(|| {
        set_stake(2, 25);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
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
fn signed_candidate_registration_uses_reserved_balance() {
    new_test_ext().execute_with(|| {
        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(20), 20, 0, 0),
            crate::Error::<Test>::CandidateStakeTooLow
        );

        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(20), 20, 100, 0),
            crate::Error::<Test>::InsufficientStake
        );

        set_stake(20, 50);

        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(20), 21, 50, 0),
            crate::Error::<Test>::DelegateIdMismatch
        );
        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(20), 20, 50, 1),
            crate::Error::<Test>::SelfReportedReputation
        );

        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(20),
            20,
            50,
            0
        ));
        assert_eq!(free_stake(20), 1);
        assert_eq!(locked_stake(20), 50);
    });
}

#[test]
fn candidate_registration_requires_minimum_stake() {
    new_test_ext().execute_with(|| {
        set_stake(20, 50);

        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(20), 20, 0, 0),
            crate::Error::<Test>::CandidateStakeTooLow
        );
        assert_eq!(Dpos::candidate_count(), 0);
        assert!(Dpos::candidates(20).is_none());
        assert_eq!(locked_stake(20), 0);
    });
}

#[test]
fn pallet_enforces_candidate_limit() {
    new_test_ext().execute_with(|| {
        for account in 1..=8u64 {
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                account,
                account as u128 * 10,
                5_000,
            ));
        }

        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::root(), 9, 90, 5_000),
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
            RuntimeOrigin::root(),
            1,
            100,
            8_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            2,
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

fn register_test_candidate(id: u64) {
    set_stake(id, 100);
    assert_ok!(Dpos::register_candidate(
        RuntimeOrigin::root(),
        id,
        100,
        5_000
    ));
}

fn flood_delegators(candidate: u64, start: u64, count: u64) {
    for offset in 0..count {
        let delegator = start + offset;
        set_stake(delegator, 10);
        assert_ok!(Dpos::delegate(
            RuntimeOrigin::signed(delegator),
            candidate,
            10
        ));
    }
}

#[test]
fn unregister_rolls_back_when_cleanup_queue_is_full() {
    new_test_ext().execute_with(|| {
        // Fill the 4-slot cleanup queue: each candidate has more delegators
        // than one MaxDelegationsPerCleanup (8) batch can drain.
        for index in 0..4u64 {
            let candidate = 100 + index;
            register_test_candidate(candidate);
            flood_delegators(candidate, 1_000 + index * 20, 9);
            assert_ok!(Dpos::unregister_candidate(RuntimeOrigin::root(), candidate));
        }
        assert_eq!(Dpos::delegation_cleanup_pending().len(), 4);

        register_test_candidate(200);
        flood_delegators(200, 2_000, 9);
        assert_noop!(
            Dpos::unregister_candidate(RuntimeOrigin::root(), 200),
            crate::Error::<Test>::CleanupQueueFull
        );
        // Transactional: the candidate and its delegations must still be
        // intact (Codex P2).
        assert!(Dpos::candidates(200).is_some());
        assert_eq!(Dpos::candidate_count(), 1);
        assert_eq!(Dpos::delegated_stake(200), 90);
    });
}

#[test]
fn slash_overflows_to_durable_map_when_cleanup_queue_is_full() {
    new_test_ext().execute_with(|| {
        for index in 0..4u64 {
            let candidate = 100 + index;
            register_test_candidate(candidate);
            flood_delegators(candidate, 1_000 + index * 20, 9);
            assert_ok!(Dpos::unregister_candidate(RuntimeOrigin::root(), candidate));
        }

        register_test_candidate(200);
        flood_delegators(200, 2_000, 9);
        Dpos::slash_offender(&200, sp_runtime::Perbill::from_percent(100));

        assert!(Dpos::candidates(200).is_none());
        // One bounded batch only — leftovers live in the overflow map, not
        // drained inline (Codex P1).
        assert!(Dpos::delegation_cleanup_overflow(200).is_some());
        set_stake(200, 100);
        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::root(), 200, 100, 5_000),
            crate::Error::<Test>::CleanupInProgress
        );

        // Permissionless crank finishes the remainder one batch at a time.
        let mut safety = 0u32;
        while Dpos::delegation_cleanup_overflow(200).is_some() && safety < 16 {
            assert_ok!(Dpos::crank_delegation_cleanup(RuntimeOrigin::signed(1)));
            safety += 1;
        }
        assert!(Dpos::delegation_cleanup_overflow(200).is_none());
        assert_eq!(Dpos::delegated_stake(200), 0);
        for offset in 0..9u64 {
            assert_eq!(Dpos::delegation_of(2_000 + offset), None);
        }
    });
}

#[test]
#[should_panic(expected = "duplicate DPoS genesis candidate configured")]
fn genesis_config_rejects_duplicate_delegate_ids() {
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage");
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 10_000)],
        dev_accounts: None,
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis config");
    crate::GenesisConfig::<Test> {
        candidates: vec![
            DelegateCandidate {
                delegate_id: 1,
                stake: 100,
                reputation: 8_000,
            },
            DelegateCandidate {
                delegate_id: 1,
                stake: 200,
                reputation: 9_000,
            },
        ],
    }
    .assimilate_storage(&mut storage)
    .expect("dpos genesis config");
}

#[test]
fn signed_stake_update_preserves_existing_reputation() {
    new_test_ext().execute_with(|| {
        set_stake(1, 500);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            8_500
        ));
        assert_eq!(Dpos::candidates(1).expect("candidate").reputation, 8_500);

        // Signed stake increase must pass reputation == 0 and keep the stored
        // reputation intact rather than resetting it to 0.
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::signed(1),
            1,
            250,
            0
        ));
        let updated = Dpos::candidates(1).expect("candidate");
        assert_eq!(updated.stake, 250);
        assert_eq!(updated.reputation, 8_500);

        // Signed callers still cannot self-report a non-zero reputation.
        assert_noop!(
            Dpos::register_candidate(RuntimeOrigin::signed(1), 1, 300, 9_999),
            crate::Error::<Test>::SelfReportedReputation
        );

        // Root updates continue to set reputation explicitly.
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            300,
            7_000
        ));
        assert_eq!(Dpos::candidates(1).expect("candidate").reputation, 7_000);
    });
}

#[test]
fn run_election_keeps_active_delegates_in_sync_until_session_start() {
    new_test_ext_with_candidates(vec![
        DelegateCandidate {
            delegate_id: 1,
            stake: 100,
            reputation: 5_000,
        },
        DelegateCandidate {
            delegate_id: 2,
            stake: 200,
            reputation: 5_000,
        },
    ])
    .execute_with(|| {
        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![2, 1]);

        set_stake(3, 500);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            3,
            500,
            9_000
        ));

        // Manual run_election stages PlannedDelegates without mutating
        // ActiveDelegates mid-session or incrementing ElectionRound twice.
        assert_ok!(Dpos::run_election(RuntimeOrigin::root()));
        assert_eq!(Dpos::active_delegates().into_inner(), vec![2, 1]);
        assert_eq!(Dpos::election_round(), 1);
        assert_eq!(
            Dpos::planned_delegates()
                .expect("planned delegates")
                .into_inner(),
            vec![3, 2, 1]
        );

        // Activating the next session promotes PlannedDelegates and increments
        // ElectionRound exactly once.
        Dpos::do_start_session(1);
        assert_eq!(Dpos::active_delegates().into_inner(), vec![3, 2, 1]);
        assert!(Dpos::planned_delegates().is_none());
        assert_eq!(Dpos::election_round(), 2);
    });
}

#[test]
fn slash_offender_evicts_planned_delegates_and_emits_actual_slashed() {
    new_test_ext().execute_with(|| {
        frame_system::Pallet::<Test>::set_block_number(1);
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            1,
            100,
            5_000
        ));
        assert_ok!(Dpos::register_candidate(
            RuntimeOrigin::root(),
            2,
            200,
            5_000
        ));

        assert_eq!(Dpos::plan_new_session(1), Some(vec![2, 1]));
        assert_eq!(
            Dpos::planned_delegates()
                .expect("planned delegates")
                .into_inner(),
            vec![2, 1]
        );

        // Simulate a reserve shortfall (only 40 of 200 still reserved) so
        // `slash_reserved` returns a non-zero remainder; CandidateSlashed must
        // report the actual burned amount (40), not raw `slash_amount` (100).
        let _ = <Balances as ReservableCurrency<u64>>::unreserve(&2, 160);
        Dpos::slash_offender(&2, sp_runtime::Perbill::from_percent(50));

        assert_eq!(
            Dpos::planned_delegates()
                .expect("remaining planned delegate")
                .into_inner(),
            vec![1]
        );
        frame_system::Pallet::<Test>::assert_has_event(RuntimeEvent::Dpos(
            crate::Event::CandidateSlashed {
                account: 2,
                amount: 40,
            },
        ));

        // Evicting the last planned delegate clears PlannedDelegates to None
        // instead of leaving Some([]) which would wipe ActiveDelegates.
        Dpos::slash_offender(&1, sp_runtime::Perbill::from_percent(100));
        assert!(Dpos::planned_delegates().is_none());
    });
}

#[test]
fn rotation_handles_slots_above_u32_max() {
    let delegates = vec![10u64, 20u64, 30u64];
    // 2^32 % 3 == 1 (truncating to u32 first would yield 0).
    let slot = u64::from(u32::MAX) + 1;
    assert_eq!(delegate_for_slot(&delegates, slot), Some(20));
    assert_eq!(delegate_for_slot(&delegates, slot + 1), Some(30));
}
