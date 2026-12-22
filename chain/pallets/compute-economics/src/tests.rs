use super::*;
use crate as economics;
use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types,
    traits::{ConstU32, ConstU64, ConstU128},
};
use sp_runtime::BuildStorage;
type Block = frame_system::mocking::MockBlock<Test>;
frame_support::parameter_types! { pub static RewardsActive: bool = true; }
construct_runtime!(pub enum Test { System:frame_system, Balances:pallet_balances, Economics:economics });
#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u128;
    type Lookup = sp_runtime::traits::IdentityLookup<u128>;
    type AccountData = pallet_balances::AccountData<u128>;
}
#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type Balance = u128;
    type AccountStore = System;
    type ExistentialDeposit = ConstU128<1>;
}
pub struct Policy;
impl BudgetPolicy for Policy {
    fn principal(_: u8) -> u128 {
        1000
    }
    fn annual(_: u8, _: u32) -> u128 {
        100
    }
}
parameter_types! { pub const Id:PalletId=PalletId(*b"cmp/eco!"); pub const Eta:Permill=Permill::from_percent(25); }
impl Config for Test {
    type RewardsActive = RewardsActive;
    type Currency = Balances;
    type GovernanceOrigin = frame_system::EnsureRoot<u128>;
    type Policy = Policy;
    type SettlementEligibility = Eligibility;
    type SessionServiceOrigin = frame_system::EnsureRoot<u128>;
    type SafetyOrigin = frame_system::EnsureRoot<u128>;
    type CompletedSessions = Sessions;
    type MaxPauseBlocks = ConstU64<10>;
    type PalletId = Id;
    type BlocksPerYear = ConstU64<100>;
    type GrantDelay = ConstU64<5>;
    type MaxRecipients = ConstU32<8>;
    type Eta = Eta;
}
thread_local! {static ELIGIBLE:std::cell::RefCell<std::collections::BTreeMap<[u8;32],RewardEvidence<u128>>>=const {std::cell::RefCell::new(std::collections::BTreeMap::new())};}
pub struct Eligibility;
impl DeliveryEligibility<u128> for Eligibility {
    fn finalized_reward(job: [u8; 32]) -> Option<RewardEvidence<u128>> {
        ELIGIBLE.with(|m| m.borrow().get(&job).cloned())
    }
}
fn eligible(id: u8, fee: u128, roles: Vec<(u128, u128)>) {
    ELIGIBLE.with(|m| {
        m.borrow_mut()
            .insert([id; 32], (fee, Permill::one(), roles))
    });
}
fn seal(period: u32, jobs: Vec<u8>, budget: u128) -> DispatchResult {
    Economics::seal_delivery_period(
        RuntimeOrigin::root(),
        period,
        jobs.into_iter()
            .map(|i| [i; 32])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
        budget,
        [9; 32],
    )
}
fn claim(jobs: Vec<u8>) -> DispatchResult {
    Economics::settle_delivery(
        RuntimeOrigin::signed(99),
        jobs.into_iter()
            .map(|i| [i; 32])
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    )
}
fn ext() -> sp_io::TestExternalities {
    RewardsActive::set(true);
    ELIGIBLE.with(|m| m.borrow_mut().clear());
    let mut t = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(1, 10000)],
        ..Default::default()
    }
    .assimilate_storage(&mut t)
    .unwrap();
    GenesisConfig::<Test>::default()
        .assimilate_storage(&mut t)
        .unwrap();
    t.into()
}
fn fund(pool: u8) {
    assert_ok!(Economics::fund(RuntimeOrigin::signed(1), pool, 1000));
    assert_ok!(Economics::approve_budget(
        RuntimeOrigin::root(),
        pool,
        0,
        100
    ));
}

#[test]
fn halted_incentives_preserve_session_rights() {
    ext().execute_with(|| {
        fund(CONSENSUS);
        assert_ok!(Economics::attest_session(
            RuntimeOrigin::root(),
            1,
            CONSENSUS,
            [9; 32],
            vec![(2, 10)].try_into().unwrap()
        ));
        System::set_block_number(5);
        RewardsActive::set(false);
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::root(),
                2,
                CONSENSUS,
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::settle_session(RuntimeOrigin::signed(2), 1),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::seal_delivery_period(
                RuntimeOrigin::root(),
                0,
                BoundedVec::default(),
                0,
                [0; 32]
            ),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::settle_delivery(RuntimeOrigin::signed(2), BoundedVec::default()),
            Error::<Test>::RewardsHalted
        );
        assert_eq!(Committed::<Test>::get(CONSENSUS, 0), 10);
        assert!(!SessionPaid::<Test>::get(1));
        RewardsActive::set(true);
        assert_ok!(Economics::settle_session(RuntimeOrigin::signed(2), 1));
        assert_eq!(Balances::free_balance(2), 10);
    });
}

#[test]
fn halted_delivery_preserves_sealed_allocation_and_resumes() {
    ext().execute_with(|| {
        fund(DELIVERY);
        eligible(1, 100, vec![(2, 20)]);
        System::set_block_number(100);
        RewardsActive::set(false);
        assert_noop!(seal(0, vec![1], 20), Error::<Test>::RewardsHalted);
        RewardsActive::set(true);
        assert_ok!(seal(0, vec![1], 20));
        RewardsActive::set(false);
        assert_noop!(claim(vec![1]), Error::<Test>::RewardsHalted);
        assert!(!DeliveryPaid::<Test>::get([1; 32]));
        assert_eq!(Committed::<Test>::get(DELIVERY, 0), 20);
        RewardsActive::set(true);
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 20);
    });
}
#[test]
fn cliff_and_exact_integer_vesting() {
    assert_eq!(vested(150_000_000, 12), 0);
    assert_eq!(vested(150_000_000, 30), 75_000_000);
    assert_eq!(vested(150_000_000, 48), 150_000_000);
    assert_eq!(vested(36, 13), 1);
    assert_eq!(vested(u128::MAX, 48), u128::MAX);
}
#[test]
fn funded_delivery_aggregate_and_replay() {
    ext().execute_with(|| {
        fund(DELIVERY);
        System::set_block_number(100);
        eligible(1, 100, vec![(2, 20), (3, 20)]);
        assert_noop!(seal(0, vec![1], 25), Error::<Test>::BudgetExceeded);
        eligible(1, 100, vec![(2, 20), (3, 5)]);
        let issuance = Balances::total_issuance();
        assert_ok!(seal(0, vec![1], 25));
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 20);
        assert_eq!(Balances::total_issuance(), issuance);
        assert_noop!(claim(vec![1]), Error::<Test>::Duplicate);
    });
}

#[test]
fn immutable_budget_related_project_and_timelock() {
    ext().execute_with(|| {
        fund(TREASURY);
        assert_noop!(
            Economics::approve_budget(RuntimeOrigin::root(), TREASURY, 0, 99),
            Error::<Test>::Duplicate
        );
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [2; 32],
            2,
            6,
            [9; 32]
        ));
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [3; 32],
                TREASURY,
                [2; 32],
                3,
                5,
                [9; 32]
            ),
            Error::<Test>::BudgetExceeded
        );
        assert_noop!(
            Economics::execute_grant(RuntimeOrigin::signed(1), [1; 32]),
            Error::<Test>::NotReady
        );
        System::set_block_number(5);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(1), [1; 32]));
        assert_noop!(
            Economics::execute_grant(RuntimeOrigin::signed(1), [1; 32]),
            Error::<Test>::Duplicate
        );
    });
}
#[test]
fn annual_unused_capacity_never_carries_and_session_unique() {
    ext().execute_with(|| {
        fund(CONSENSUS);
        fund(VALIDATOR_FEES);
        assert_ok!(Economics::pay_session(1, CONSENSUS, vec![(2, 10)]));
        assert_noop!(
            Economics::pay_session(1, VALIDATOR_FEES, vec![(2, 10)]),
            Error::<Test>::Duplicate
        );
        System::set_block_number(100);
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            CONSENSUS,
            1,
            100
        ));
        assert_noop!(
            Economics::pay_session(2, CONSENSUS, vec![(2, 101)]),
            Error::<Test>::BudgetExceeded
        );
    });
}
#[test]
fn failed_transfer_rolls_back_prior_transfers() {
    ext().execute_with(|| {
        assert_ok!(Economics::fund(RuntimeOrigin::signed(1), DELIVERY, 16));
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            DELIVERY,
            0,
            100
        ));
        eligible(1, 100, vec![(2, 5), (3, 10)]);
        System::set_block_number(100);
        assert_ok!(seal(0, vec![1], 15));
        drop(
            <Balances as frame_support::traits::Currency<u128>>::make_free_balance_be(
                &Economics::account(DELIVERY),
                6,
            ),
        );
        assert!(claim(vec![1]).is_err());
        assert_eq!(Balances::free_balance(2), 0);
        assert!(!DeliveryPaid::<Test>::get([1; 32]));
        assert_eq!(TotalCommitted::<Test>::get(DELIVERY), 15);
    });
}

#[test]
fn funded_team_cliff_and_linear_claims() {
    ext().execute_with(|| {
        fund(TEAM);
        assert_ok!(Economics::allocate_team(RuntimeOrigin::root(), 2, 360));
        System::set_block_number(100);
        assert_noop!(
            Economics::claim_team(RuntimeOrigin::signed(2)),
            Error::<Test>::NotReady
        );
        System::set_block_number(200);
        assert_ok!(Economics::claim_team(RuntimeOrigin::signed(2)));
        assert_eq!(Balances::free_balance(2), 120);
        System::set_block_number(400);
        assert_ok!(Economics::claim_team(RuntimeOrigin::signed(2)));
        assert_eq!(Balances::free_balance(2), 360);
        assert_noop!(
            Economics::claim_team(RuntimeOrigin::signed(2)),
            Error::<Test>::NotReady
        );
    });
}
#[test]
fn burn_does_not_reopen_issuance_capacity() {
    let mut ledger = IssuanceLedger {
        lifetime_minted: 100,
        lifetime_burned: 0,
    };
    assert_eq!(ledger.record_burn(50), Ok(()));
    assert_eq!(ledger.outstanding(), 50);
    assert!(ledger.record_mint(1, 100).is_err());
    assert_eq!(ledger.lifetime_minted, 100);
}
#[test]
fn fees_are_existing_funds_and_separate_from_principal() {
    ext().execute_with(|| {
        use frame_support::traits::{Currency, OnUnbalanced, WithdrawReasons};
        let issuance = Balances::total_issuance();
        let imbalance = Balances::withdraw(
            &1,
            100,
            WithdrawReasons::TRANSACTION_PAYMENT,
            ExistenceRequirement::KeepAlive,
        )
        .unwrap();
        CandidateFeeHandler::<Test>::on_unbalanced(imbalance);
        assert_eq!(
            Balances::free_balance(Economics::account(VALIDATOR_FEES)),
            60
        );
        assert_eq!(
            Balances::free_balance(Economics::account(PROTOCOL_REVENUE)),
            40
        );
        assert_eq!(Balances::total_issuance(), issuance);
        assert_eq!(Paid::<Test>::get(CONSENSUS), 0);
    });
}
#[test]
fn candidate_is_bounded_and_inheritance_scales() {
    assert_eq!(
        (0..6).map(CandidatePolicy::principal).sum::<u128>(),
        CANDIDATE_SUPPLY_CAP
    );
    assert_eq!(
        (0..8)
            .map(|y| CandidatePolicy::annual(DELIVERY, y))
            .sum::<u128>(),
        CandidatePolicy::principal(DELIVERY)
    );
    assert_eq!(
        (0..5)
            .map(|y| CandidatePolicy::annual(CONSENSUS, y))
            .sum::<u128>(),
        CandidatePolicy::principal(CONSENSUS)
    );
    assert_eq!(CandidatePolicy::annual(DELIVERY, 8), 0);
    let inherited = 123456789;
    let pools = (0..6)
        .map(|p| scaled_candidate_principal(p, inherited).unwrap())
        .sum::<u128>();
    assert!(pools + inherited <= CANDIDATE_SUPPLY_CAP);
    assert_eq!(
        scaled_candidate_principal(DELIVERY, CANDIDATE_SUPPLY_CAP + 1),
        None
    );
}
#[test]
fn grant_approvals_cannot_overcommit_period() {
    ext().execute_with(|| {
        fund(TREASURY);
        for id in 0..10u8 {
            assert_ok!(Economics::approve_grant(
                RuntimeOrigin::root(),
                [id; 32],
                TREASURY,
                [id; 32],
                2,
                10,
                [9; 32]
            ));
        }
        assert_eq!(Committed::<Test>::get(TREASURY, 0), 100);
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [11; 32],
                TREASURY,
                [11; 32],
                2,
                1,
                [9; 32]
            ),
            Error::<Test>::BudgetExceeded
        );
    });
}
#[test]
fn proportional_rounding_is_exact_and_retains_dust() {
    assert_eq!(proportional_caps(&[5, 5, 5], 10), Some(vec![3, 3, 3]));
    assert_eq!(bounded_mul_div(u128::MAX, u128::MAX, u128::MAX), u128::MAX);
    for a in 0..100u128 {
        for b in 0..100u128 {
            assert_eq!(bounded_mul_div(a, b, 100), a * b / 100);
        }
    }
}
#[test]
fn batch_period_budget_scales_all_roles_and_jobs_together() {
    ext().execute_with(|| {
        fund(DELIVERY);
        eligible(1, 400, vec![(2, 60), (3, 40)]);
        eligible(2, 400, vec![(4, 100)]);
        System::set_block_number(100);
        assert_ok!(seal(0, vec![1, 2], 100));
        assert_ok!(claim(vec![1, 2]));
        assert_eq!(Balances::free_balance(2), 30);
        assert_eq!(Balances::free_balance(3), 20);
        assert_eq!(Balances::free_balance(4), 50);
        assert_eq!(AnnualPaid::<Test>::get(DELIVERY, 0), 100);
    });
}

#[test]
fn no_self_reported_delivery_eligibility() {
    ext().execute_with(|| {
        fund(DELIVERY);
        let jobs = vec![[1; 32]].try_into().unwrap();
        assert_noop!(
            Economics::settle_delivery(RuntimeOrigin::signed(1), jobs),
            Error::<Test>::UnsealedDelivery
        );
        assert_eq!(Paid::<Test>::get(DELIVERY), 0);
    });
}

pub struct Sessions;
impl CompletedSessions<u128> for Sessions {
    fn authorities(session: u32) -> Option<Vec<u128>> {
        if session == 1 { Some(vec![2, 3]) } else { None }
    }
}
#[test]
fn explicit_seal_budget_is_funded_and_never_recomputed_by_keeper() {
    ext().execute_with(|| {
        assert_ok!(Economics::fund(RuntimeOrigin::signed(1), DELIVERY, 11));
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            DELIVERY,
            0,
            100
        ));
        eligible(1, 100, vec![(2, 10), (3, 10)]);
        System::set_block_number(100);
        assert_noop!(seal(0, vec![1], 20), Error::<Test>::BudgetExceeded);
        assert!(!DeliveryAllocations::<Test>::contains_key([1; 32]));
        assert_ok!(seal(0, vec![1], 10));
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 5);
        assert_eq!(Balances::free_balance(3), 5);
        assert_eq!(Balances::free_balance(Economics::account(DELIVERY)), 1);
    });
}

#[test]
fn session_attestation_requires_authorized_completed_membership_and_unique_funded_exit() {
    ext().execute_with(|| {
        fund(CONSENSUS);
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::signed(2),
                1,
                CONSENSUS,
                [9; 32],
                vec![(2, 10)].try_into().unwrap()
            ),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::root(),
                2,
                CONSENSUS,
                [9; 32],
                vec![(2, 10)].try_into().unwrap()
            ),
            Error::<Test>::NotReady
        );
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::root(),
                1,
                CONSENSUS,
                [9; 32],
                vec![(4, 10)].try_into().unwrap()
            ),
            Error::<Test>::InvalidRecipients
        );
        assert_ok!(Economics::attest_session(
            RuntimeOrigin::root(),
            1,
            CONSENSUS,
            [9; 32],
            vec![(2, 10), (3, 20)].try_into().unwrap()
        ));
        assert_eq!(Committed::<Test>::get(CONSENSUS, 0), 30);
        assert_noop!(
            Economics::settle_session(RuntimeOrigin::signed(2), 1),
            Error::<Test>::NotReady
        );
        assert_ok!(Economics::pause_new_grants(RuntimeOrigin::root(), [7; 32]));
        System::set_block_number(5);
        assert_ok!(Economics::settle_session(RuntimeOrigin::signed(2), 1));
        assert_eq!(Balances::free_balance(2), 10);
        assert_eq!(Balances::free_balance(3), 20);
        assert_eq!(Committed::<Test>::get(CONSENSUS, 0), 0);
        assert_noop!(
            Economics::settle_session(RuntimeOrigin::signed(2), 1),
            Error::<Test>::Duplicate
        );
    });
}
#[test]
fn milestone_evidence_and_bounded_pause_preserve_approved_grant_exits() {
    ext().execute_with(|| {
        fund(TREASURY);
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [1; 32],
                TREASURY,
                [1; 32],
                2,
                5,
                [0; 32]
            ),
            Error::<Test>::InvalidEvidence
        );
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [1; 32],
            2,
            5,
            [9; 32]
        ));
        assert_eq!(Grants::<Test>::get([1; 32]).unwrap().milestone, [9; 32]);
        assert_ok!(Economics::pause_new_grants(RuntimeOrigin::root(), [7; 32]));
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [2; 32],
                TREASURY,
                [2; 32],
                2,
                5,
                [9; 32]
            ),
            Error::<Test>::Paused
        );
        assert_noop!(
            Economics::pause_new_grants(RuntimeOrigin::root(), [8; 32]),
            Error::<Test>::Paused
        );
        System::set_block_number(5);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(2), [1; 32]));
        System::set_block_number(10);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [2; 32],
            TREASURY,
            [2; 32],
            2,
            5,
            [9; 32]
        ));
    });
}
#[test]
fn completed_session_snapshot_is_bounded_immutable_and_not_user_callable() {
    ext().execute_with(|| {
        assert_eq!(<Economics as CompletedSessions<u128>>::authorities(5), None);
        assert_noop!(
            Economics::record_completed_session(5, vec![2, 2]),
            Error::<Test>::InvalidRecipients
        );
        assert_ok!(Economics::record_completed_session(5, vec![2, 3]));
        assert_eq!(
            <Economics as CompletedSessions<u128>>::authorities(5),
            Some(vec![2, 3])
        );
        assert_noop!(
            Economics::record_completed_session(5, vec![4]),
            Error::<Test>::Duplicate
        );
    });
}
#[test]
fn team_allocations_require_actual_pool_backing() {
    ext().execute_with(|| {
        assert_noop!(
            Economics::allocate_team(RuntimeOrigin::root(), 2, 100),
            Error::<Test>::BudgetExceeded
        );
    });
}
#[test]
fn credit_fee_adapter_conserves_funded_existing_cmp() {
    ext().execute_with(|| {
        use frame_support::traits::{
            OnUnbalanced,
            fungible::Balanced,
            tokens::{Fortitude, Precision, Preservation},
        };
        let issuance = Balances::total_issuance();
        let credit = <Balances as Balanced<u128>>::withdraw(
            &1,
            100,
            Precision::Exact,
            Preservation::Preserve,
            Fortitude::Polite,
        )
        .unwrap();
        CandidateCreditFeeHandler::<Test, Balances>::on_unbalanced(credit);
        assert_eq!(
            Balances::free_balance(Economics::account(VALIDATOR_FEES)),
            60
        );
        assert_eq!(
            Balances::free_balance(Economics::account(PROTOCOL_REVENUE)),
            40
        );
        assert_eq!(Balances::total_issuance(), issuance);
    });
}
#[test]
fn snapshot_failure_is_visible_and_excludes_conflicting_and_oversized_sessions() {
    ext().execute_with(|| {
        System::set_block_number(1);
        Economics::record_session_snapshot_or_failure(1, vec![2, 3]);
        assert_eq!(SessionSnapshotFailures::<Test>::get(1), None);
        Economics::record_session_snapshot_or_failure(1, vec![4]);
        assert_eq!(SessionSnapshotFailures::<Test>::get(1), Some(1));
        assert_eq!(<Economics as CompletedSessions<u128>>::authorities(1), None);
        fund(CONSENSUS);
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::root(),
                1,
                CONSENSUS,
                [9; 32],
                vec![(2, 10)].try_into().unwrap()
            ),
            Error::<Test>::NotEligible
        );
        assert_noop!(
            Economics::pay_session(1, CONSENSUS, vec![(2, 10)]),
            Error::<Test>::NotEligible
        );
        Economics::record_session_snapshot_or_failure(2, (1..=9).collect());
        assert_eq!(SessionSnapshotFailures::<Test>::get(2), Some(3));
        assert_eq!(<Economics as CompletedSessions<u128>>::authorities(2), None);
        assert!(!CompletedSessionAuthorities::<Test>::contains_key(2));
        System::assert_has_event(RuntimeEvent::Economics(Event::SessionSnapshotFailed {
            session: 2,
            code: 3,
        }));
        Economics::record_session_snapshot_or_failure(3, vec![]);
        assert_eq!(SessionSnapshotFailures::<Test>::get(3), Some(2));
        Economics::record_session_snapshot_or_failure(4, vec![2, 2]);
        assert_eq!(SessionSnapshotFailures::<Test>::get(4), Some(4));
    });
}

#[test]
fn mature_grant_and_session_remain_claimable_across_year_boundary() {
    ext().execute_with(|| {
        fund(TREASURY);
        fund(CONSENSUS);
        System::set_block_number(98);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [7; 32],
            TREASURY,
            [7; 32],
            2,
            10,
            [9; 32]
        ));
        assert_ok!(Economics::attest_session(
            RuntimeOrigin::root(),
            1,
            CONSENSUS,
            [9; 32],
            vec![(3, 20)].try_into().unwrap()
        ));
        System::set_block_number(102);
        assert_noop!(
            Economics::execute_grant(RuntimeOrigin::signed(99), [7; 32]),
            Error::<Test>::NotReady
        );
        assert_noop!(
            Economics::settle_session(RuntimeOrigin::signed(99), 1),
            Error::<Test>::NotReady
        );
        System::set_block_number(103);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(99), [7; 32]));
        System::set_block_number(350);
        assert_ok!(Economics::settle_session(RuntimeOrigin::signed(99), 1));
        assert_eq!(Balances::free_balance(2), 10);
        assert_eq!(Balances::free_balance(3), 20);
        assert_eq!(AnnualPaid::<Test>::get(TREASURY, 0), 10);
        assert_eq!(AnnualPaid::<Test>::get(CONSENSUS, 0), 20);
        assert_eq!(AnnualPaid::<Test>::get(TREASURY, 1), 0);
        assert_eq!(AnnualPaid::<Test>::get(CONSENSUS, 3), 0);
        assert_eq!(Committed::<Test>::get(TREASURY, 0), 0);
        assert_eq!(TotalCommitted::<Test>::get(CONSENSUS), 0);
    });
}

#[test]
fn prior_year_obligations_remain_backed_when_new_year_grants_are_approved() {
    ext().execute_with(|| {
        assert_ok!(Economics::fund(RuntimeOrigin::signed(1), TREASURY, 21));
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            TREASURY,
            0,
            100
        ));
        System::set_block_number(98);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [1; 32],
            2,
            10,
            [9; 32]
        ));
        System::set_block_number(100);
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            TREASURY,
            1,
            100
        ));
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [2; 32],
            TREASURY,
            [2; 32],
            3,
            10,
            [9; 32]
        ));
        assert_eq!(TotalCommitted::<Test>::get(TREASURY), 20);
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [3; 32],
                TREASURY,
                [3; 32],
                4,
                1,
                [9; 32]
            ),
            Error::<Test>::BudgetExceeded
        );
        System::set_block_number(103);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(99), [1; 32]));
        assert_eq!(TotalCommitted::<Test>::get(TREASURY), 10);
        assert_eq!(Balances::free_balance(Economics::account(TREASURY)), 11);
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [3; 32],
                TREASURY,
                [3; 32],
                4,
                1,
                [9; 32]
            ),
            Error::<Test>::BudgetExceeded
        );
    });
}

#[test]
fn lifetime_principal_counts_old_and_new_year_unpaid_commitments() {
    ext().execute_with(|| {
        fund(TREASURY);
        Paid::<Test>::insert(TREASURY, 990);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [1; 32],
            2,
            6,
            [9; 32]
        ));
        System::set_block_number(100);
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            TREASURY,
            1,
            100
        ));
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [2; 32],
                TREASURY,
                [2; 32],
                3,
                6,
                [9; 32]
            ),
            Error::<Test>::BudgetExceeded
        );
        assert_eq!(TotalCommitted::<Test>::get(TREASURY), 6);
    });
}

#[test]
fn split_batches_and_keeper_order_cannot_change_sealed_allocations() {
    fn run(order: Vec<Vec<u8>>) -> (u128, u128) {
        let mut result = (0, 0);
        ext().execute_with(|| {
            fund(DELIVERY);
            eligible(1, 400, vec![(2, 100)]);
            eligible(2, 400, vec![(3, 100)]);
            System::set_block_number(100);
            assert_ok!(seal(0, vec![1, 2], 100));
            assert_eq!(TotalCommitted::<Test>::get(DELIVERY), 100);
            assert_ok!(Economics::fund(RuntimeOrigin::signed(1), DELIVERY, 50));
            for batch in order {
                assert_ok!(claim(batch));
            }
            result = (Balances::free_balance(2), Balances::free_balance(3));
            assert_eq!(result, (50, 50));
            assert_eq!(TotalCommitted::<Test>::get(DELIVERY), 0);
            assert_eq!(AnnualPaid::<Test>::get(DELIVERY, 0), 100);
        });
        result
    }
    assert_eq!(run(vec![vec![1], vec![2]]), run(vec![vec![2], vec![1]]));
    assert_eq!(run(vec![vec![1, 2]]), (50, 50));
}

#[test]
fn no_funds_or_budget_or_rounding_cannot_consume_any_reward_eligibility() {
    ext().execute_with(|| {
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            DELIVERY,
            0,
            100
        ));
        eligible(1, 400, vec![(2, 100)]);
        System::set_block_number(100);
        assert_noop!(claim(vec![1]), Error::<Test>::UnsealedDelivery);
        assert_noop!(seal(0, vec![1], 0), Error::<Test>::ZeroAllocation);
        assert_noop!(seal(0, vec![1], 100), Error::<Test>::BudgetExceeded);
        assert!(!DeliveryPeriods::<Test>::contains_key(0));
        assert!(!DeliveryPaid::<Test>::get([1; 32]));
        assert_ok!(Economics::fund(RuntimeOrigin::signed(1), DELIVERY, 101));
        assert_ok!(seal(0, vec![1], 100));
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 100);
    });
    ext().execute_with(|| {
        fund(DELIVERY);
        eligible(1, 8, vec![(2, 1), (3, 1)]);
        System::set_block_number(100);
        assert_noop!(seal(0, vec![1], 1), Error::<Test>::ZeroAllocation);
        assert!(!DeliveryAllocations::<Test>::contains_key([1; 32]));
        assert!(!DeliveryPaid::<Test>::get([1; 32]));
        assert_ok!(seal(0, vec![1], 2));
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 1);
        assert_eq!(Balances::free_balance(3), 1);
    });
}

#[test]
fn periods_are_closed_fiscal_years_immutable_and_jobs_never_repeat_across_years() {
    ext().execute_with(|| {
        fund(DELIVERY);
        eligible(1, 100, vec![(2, 25)]);
        assert_noop!(seal(0, vec![1], 25), Error::<Test>::PeriodNotClosed);
        System::set_block_number(100);
        assert_ok!(seal(0, vec![1], 25));
        assert_noop!(seal(0, vec![1], 25), Error::<Test>::Duplicate);
        assert_ok!(Economics::approve_budget(
            RuntimeOrigin::root(),
            DELIVERY,
            1,
            100
        ));
        System::set_block_number(200);
        assert_noop!(seal(1, vec![1], 25), Error::<Test>::Duplicate);
        assert_ok!(claim(vec![1]));
        assert_eq!(AnnualPaid::<Test>::get(DELIVERY, 0), 25);
        assert_eq!(AnnualPaid::<Test>::get(DELIVERY, 2), 0);
    });
}

#[test]
fn old_commitments_fail_closed_then_bounded_reconciliation_restores_cross_year_claims() {
    ext().execute_with(|| {
        fund(TREASURY);
        System::set_block_number(98);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [1; 32],
            2,
            10,
            [9; 32]
        ));
        CommitmentLedgerVersion::<Test>::kill();
        TotalCommitted::<Test>::remove(TREASURY);
        System::set_block_number(103);
        assert_noop!(
            Economics::execute_grant(RuntimeOrigin::signed(99), [1; 32]),
            Error::<Test>::CommitmentMigrationRequired
        );
        assert_noop!(
            Economics::approve_budget(RuntimeOrigin::root(), TREASURY, 1, 100),
            Error::<Test>::CommitmentMigrationRequired
        );
        assert_ok!(Economics::reconcile_commitments(
            RuntimeOrigin::root(),
            [8; 32]
        ));
        assert_eq!(TotalCommitted::<Test>::get(TREASURY), 10);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(99), [1; 32]));
        assert_eq!(AnnualPaid::<Test>::get(TREASURY, 0), 10);
        assert_noop!(
            Economics::reconcile_commitments(RuntimeOrigin::root(), [8; 32]),
            Error::<Test>::Duplicate
        );
    });
}

#[test]
fn oversized_or_corrupt_legacy_reconciliation_never_partially_marks_ready() {
    ext().execute_with(|| {
        CommitmentLedgerVersion::<Test>::kill();
        for year in 0..9 {
            Budgets::<Test>::insert(TREASURY, year, 100);
            Committed::<Test>::insert(TREASURY, year, 0);
        }
        assert_noop!(
            Economics::reconcile_commitments(RuntimeOrigin::root(), [8; 32]),
            Error::<Test>::TooManyLegacyEntries
        );
        assert!(CommitmentLedgerVersion::<Test>::get().is_none());
        assert_eq!(TotalCommitted::<Test>::get(TREASURY), 0);
    });
    ext().execute_with(|| {
        CommitmentLedgerVersion::<Test>::kill();
        Budgets::<Test>::insert(TREASURY, 0, 100);
        sp_io::storage::set(&Committed::<Test>::hashed_key_for(TREASURY, 0), &[255]);
        assert_noop!(
            Economics::reconcile_commitments(RuntimeOrigin::root(), [8; 32]),
            Error::<Test>::InvalidEvidence
        );
        assert!(CommitmentLedgerVersion::<Test>::get().is_none());
    });
}

#[test]
fn appended_events_preserve_existing_scale_discriminants() {
    assert_eq!(Event::<Test>::Funded { pool: 0, amount: 1 }.encode()[0], 0);
    assert_eq!(
        Event::<Test>::TeamClaimed {
            beneficiary: 2,
            amount: 1
        }
        .encode()[0],
        12
    );
    assert_eq!(
        Event::<Test>::CommitmentsReconciled { evidence: [9; 32] }.encode()[0],
        13
    );
}

#[test]
fn safety_pause_blocks_new_seals_but_preserves_previously_sealed_claims() {
    ext().execute_with(|| {
        fund(DELIVERY);
        eligible(1, 100, vec![(2, 25)]);
        System::set_block_number(100);
        assert_ok!(Economics::pause_new_grants(RuntimeOrigin::root(), [9; 32]));
        assert_noop!(seal(0, vec![1], 25), Error::<Test>::Paused);
        assert!(!DeliveryAllocations::<Test>::contains_key([1; 32]));
        System::set_block_number(110);
        assert_ok!(seal(0, vec![1], 25));
        assert_ok!(Economics::pause_new_grants(RuntimeOrigin::root(), [8; 32]));
        assert_ok!(claim(vec![1]));
        assert_eq!(Balances::free_balance(2), 25);
    });
}

#[test]
fn empty_batch_weights_are_nonzero_and_settle_charges_per_recipient() {
    use frame_support::dispatch::GetDispatchInfo;
    let attest_empty = Call::<Test>::attest_session {
        session: 1,
        pool: CONSENSUS,
        evidence: [1; 32],
        recipients: BoundedVec::default(),
    }
    .get_dispatch_info()
    .call_weight;
    assert!(attest_empty.ref_time() > 0 && attest_empty.proof_size() > 0);

    let seal_empty = Call::<Test>::seal_delivery_period {
        period: 0,
        jobs: BoundedVec::default(),
        budget: 1,
        evidence: [1; 32],
    }
    .get_dispatch_info()
    .call_weight;
    assert!(seal_empty.ref_time() > 0 && seal_empty.proof_size() > 0);

    let settle_delivery_empty = Call::<Test>::settle_delivery {
        jobs: BoundedVec::default(),
    }
    .get_dispatch_info()
    .call_weight;
    assert!(settle_delivery_empty.ref_time() > 0 && settle_delivery_empty.proof_size() > 0);

    let settle_delivery_two = Call::<Test>::settle_delivery {
        jobs: vec![[1; 32], [2; 32]].try_into().unwrap(),
    }
    .get_dispatch_info()
    .call_weight;
    // Two jobs from distinct periods can hold up to 2 * MaxRecipients transfers.
    let max_recipients = u64::from(<<Test as Config>::MaxRecipients as Get<u32>>::get());
    let expected_min_transfer_ref = 2u64 * max_recipients * 40_000_000;
    assert!(
        settle_delivery_two.ref_time()
            >= settle_delivery_empty.ref_time() + expected_min_transfer_ref
    );

    let settle_session_weight = Call::<Test>::settle_session { session: 1 }
        .get_dispatch_info()
        .call_weight;
    let expected_session_min_ref = 80_000_000 + max_recipients * 40_000_000;
    assert!(settle_session_weight.ref_time() >= expected_session_min_ref);
}

#[test]
fn rewards_halt_blocks_grants_and_team_flows_and_preserves_rights() {
    ext().execute_with(|| {
        fund(TREASURY);
        fund(TEAM);
        assert_ok!(Economics::approve_grant(
            RuntimeOrigin::root(),
            [1; 32],
            TREASURY,
            [1; 32],
            2,
            10,
            [9; 32]
        ));
        assert_ok!(Economics::allocate_team(RuntimeOrigin::root(), 3, 360));
        System::set_block_number(200);

        RewardsActive::set(false);
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [2; 32],
                TREASURY,
                [2; 32],
                2,
                10,
                [9; 32]
            ),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::execute_grant(RuntimeOrigin::signed(2), [1; 32]),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::allocate_team(RuntimeOrigin::root(), 4, 100),
            Error::<Test>::RewardsHalted
        );
        assert_noop!(
            Economics::claim_team(RuntimeOrigin::signed(3)),
            Error::<Test>::RewardsHalted
        );

        RewardsActive::set(true);
        assert_ok!(Economics::execute_grant(RuntimeOrigin::signed(2), [1; 32]));
        assert_eq!(Balances::free_balance(2), 10);
        assert_ok!(Economics::claim_team(RuntimeOrigin::signed(3)));
        assert_eq!(Balances::free_balance(3), 120);
    });
}

#[test]
fn zero_amounts_and_unmigrated_team_allocations_are_rejected() {
    ext().execute_with(|| {
        fund(TREASURY);
        fund(TEAM);
        fund(CONSENSUS);

        assert_noop!(
            Economics::fund(RuntimeOrigin::signed(1), TREASURY, 0),
            Error::<Test>::ZeroAllocation
        );
        assert_noop!(
            Economics::approve_grant(
                RuntimeOrigin::root(),
                [1; 32],
                TREASURY,
                [1; 32],
                2,
                0,
                [9; 32]
            ),
            Error::<Test>::ZeroAllocation
        );
        assert_noop!(
            Economics::allocate_team(RuntimeOrigin::root(), 2, 0),
            Error::<Test>::ZeroAllocation
        );
        assert_noop!(
            Economics::attest_session(
                RuntimeOrigin::root(),
                1,
                CONSENSUS,
                [9; 32],
                vec![(2, 0)].try_into().unwrap()
            ),
            Error::<Test>::ZeroAllocation
        );

        // allocate_team must fail closed when commitment ledger version is missing.
        CommitmentLedgerVersion::<Test>::kill();
        assert_noop!(
            Economics::allocate_team(RuntimeOrigin::root(), 2, 100),
            Error::<Test>::CommitmentMigrationRequired
        );
    });
}
