use super::*;
use crate as governance;
use core::cell::Cell;
use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types, traits::ConstU32,
};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;
construct_runtime!(pub enum Test {System:frame_system,Governance:governance});
#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type BlockWeights = TestBlockWeights;
}
parameter_types! {
    pub TestBlockWeights: frame_system::limits::BlockWeights = frame_system::limits::BlockWeights::simple_max(
        Weight::from_parts(100_000_000_000, 2_000_000));
}
thread_local! {
    static ENABLED:Cell<bool>=const {Cell::new(true)};
    static ORDINARY_DELAY:Cell<u64>=const {Cell::new(5)};
    static ORDINARY_THRESHOLD:Cell<u32>=const {Cell::new(2)};
    static FAIL_EXECUTOR:Cell<bool>=const {Cell::new(false)};
    static PROTECTED:Cell<u64>=const {Cell::new(50)};
    static REVIEW_READS:Cell<u32>=const {Cell::new(0)};
}
pub struct Policy;
impl GovernancePolicy for Policy {
    fn policy(track: Track) -> Option<TrackPolicy> {
        if !ENABLED.get() {
            return None;
        }
        Some(match track {
            Track::Ordinary | Track::Treasury => TrackPolicy {
                threshold: ORDINARY_THRESHOLD.get(),
                delay: ORDINARY_DELAY.get(),
                lifetime: 100,
            },
            Track::Emergency => TrackPolicy {
                threshold: 2,
                delay: 0,
                lifetime: 100,
            },
            _ => TrackPolicy {
                threshold: 3,
                delay: 10,
                lifetime: 100,
            },
        })
    }
}
pub struct Protected;
impl Contains<u64> for Protected {
    fn contains(who: &u64) -> bool {
        *who == PROTECTED.get()
    }
}
pub struct Executor;
impl GovernanceActions<u64> for Executor {
    fn on_genesis() {
        if Governance::governance_authority_active() {
            sp_io::storage::set(
                b"gov:test:genesis-hook",
                &(
                    CouncilMembers::<Test>::get().len() as u32,
                    SafetyMembers::<Test>::get().len() as u32,
                )
                    .encode(),
            );
        }
    }
    fn execute(_: [u8; 32], track: Track, action: &Action<u64>) -> DispatchResult {
        assert_eq!(track, action.track());
        sp_io::storage::set(b"gov:test:executed", &action.encode());
        if FAIL_EXECUTOR.get() {
            return Err(DispatchError::Other("mock action failed"));
        }
        Ok(())
    }
    fn execute_upgrade(_: [u8; 32], action: &Action<u64>, code: &[u8]) -> DispatchResult {
        assert!(matches!(action, Action::UpgradeReview { .. }));
        sp_io::storage::set(b"gov:test:code", code);
        if FAIL_EXECUTOR.get() {
            return Err(DispatchError::Other("mock upgrade failed"));
        }
        Ok(())
    }
    fn review_weight(action: &Action<u64>) -> Weight {
        if matches!(action, Action::NewOrderParameter { key: 999, .. }) {
            Weight::MAX
        } else {
            Weight::zero()
        }
    }
    fn related_parties(action: &Action<u64>) -> Result<Vec<u64>, DispatchError> {
        REVIEW_READS.set(REVIEW_READS.get() + 1);
        if matches!(action,Action::Grant{project,..} if *project==[8;32]) {
            Ok(vec![4])
        } else {
            Ok(vec![])
        }
    }
}
parameter_types! {pub static MaxPause:u64=10;}
impl Config for Test {
    type Policy = Policy;
    type ProtectedAccounts = Protected;
    type ActionExecutor = Executor;
    type MaxMembers = ConstU32<8>;
    type MaxActiveProposals = ConstU32<4>;
    type MaxPauseBlocks = MaxPause;
    type MaxUpgradeBytes = ConstU32<1024>;
}
fn ext() -> sp_io::TestExternalities {
    ENABLED.set(true);
    ORDINARY_DELAY.set(5);
    ORDINARY_THRESHOLD.set(2);
    FAIL_EXECUTOR.set(false);
    PROTECTED.set(50);
    REVIEW_READS.set(0);
    MaxPause::set(10);
    let mut storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    GenesisConfig::<Test> {
        rewards_halted: false,
        track_policies: [
            Track::Ordinary,
            Track::Treasury,
            Track::Emergency,
            Track::Recovery,
            Track::Upgrade,
            Track::Supply,
        ]
        .into_iter()
        .map(|t| (t, Policy::policy(t).unwrap()))
        .collect(),
        council_members: vec![1, 2, 3, 4, 5, 6],
        safety_members: vec![11, 12, 13, 14, 15],
    }
    .assimilate_storage(&mut storage)
    .unwrap();
    storage.into()
}
fn simple() -> Action<u64> {
    Action::NewOrderParameter { key: 1, value: 7 }
}
#[test]
fn reward_halt_tracks_validation_and_state_transitions() {
    ext().execute_with(|| {
        assert!(!Governance::rewards_halted());
        assert_eq!(
            Action::<u64>::HaltRewards { incident: [1; 32] }.track(),
            Track::Emergency
        );
        assert_eq!(
            Action::<u64>::ResumeRewards { evidence: [1; 32] }.track(),
            Track::Recovery
        );
        for action in [
            Action::HaltRewards { incident: [0; 32] },
            Action::ResumeRewards { evidence: [0; 32] },
        ] {
            assert_noop!(
                Governance::propose(
                    RuntimeOrigin::signed(11),
                    [90; 32],
                    action,
                    [9; 32],
                    BoundedVec::default()
                ),
                Error::<Test>::InvalidEvidence
            );
        }
        emergency(1, Action::HaltRewards { incident: [1; 32] });
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        assert!(Governance::rewards_halted());
        emergency(2, Action::HaltRewards { incident: [2; 32] });
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::InvalidRewardState
        );
        major(3, Action::ResumeRewards { evidence: [3; 32] });
        System::set_block_number(10);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [3; 32]));
        assert!(!Governance::rewards_halted());
        major(4, Action::ResumeRewards { evidence: [4; 32] });
        System::set_block_number(20);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [4; 32]),
            Error::<Test>::InvalidRewardState
        );
    });
}

#[test]
fn reward_halt_genesis_and_upgrade_are_fail_closed_and_idempotent() {
    use frame_support::traits::{Hooks, StorageVersion};
    let storage = RuntimeGenesisConfig::default().build_storage().unwrap();
    sp_io::TestExternalities::new(storage).execute_with(|| {
        assert_eq!(StorageVersion::get::<Governance>(), StorageVersion::new(1));
        assert!(!Governance::rewards_halted());
        StorageVersion::new(0).put::<Governance>();
        Governance::on_runtime_upgrade();
        assert!(Governance::rewards_halted());
        assert_eq!(StorageVersion::get::<Governance>(), StorageVersion::new(1));
        RewardsHalted::<Test>::put(false);
        Governance::on_runtime_upgrade();
        assert!(!Governance::rewards_halted());
    });
    let storage = RuntimeGenesisConfig {
        governance: GenesisConfig::<Test> {
            rewards_halted: true,
            ..Default::default()
        },
        ..Default::default()
    }
    .build_storage()
    .unwrap();
    sp_io::TestExternalities::new(storage).execute_with(|| assert!(Governance::rewards_halted()));
}
fn propose(id: u8, who: u64, action: Action<u64>) {
    assert_ok!(Governance::propose(
        RuntimeOrigin::signed(who),
        [id; 32],
        action,
        [9; 32],
        BoundedVec::default()
    ));
}
fn approve(id: u8, who: u64) {
    assert_ok!(Governance::approve(RuntimeOrigin::signed(who), [id; 32]));
}
fn ready(id: u8, action: Action<u64>) {
    propose(id, 1, action);
    approve(id, 2);
    approve(id, 3);
}
fn major(id: u8, action: Action<u64>) {
    ready(id, action);
    approve(id, 4);
}
fn emergency(id: u8, action: Action<u64>) {
    propose(id, 11, action);
    approve(id, 12);
    approve(id, 13);
}

#[test]
fn defaults_are_disabled_with_empty_councils() {
    let storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    sp_io::TestExternalities::new(storage).execute_with(|| {
        assert!(CouncilMembers::<Test>::get().is_empty());
        assert!(SafetyMembers::<Test>::get().is_empty());
        assert_eq!(<() as GovernancePolicy>::policy(Track::Supply), None);
        ENABLED.set(false);
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [1; 32],
                simple(),
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::Disabled
        );
    });
}
#[test]
fn proposal_approval_and_execution_have_distinct_roles_and_timelock() {
    ext().execute_with(|| {
        System::set_block_number(1);
        propose(1, 1, simple());
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(1), [1; 32]),
            Error::<Test>::SeparationRequired
        );
        approve(1, 2);
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(2), [1; 32]),
            Error::<Test>::Duplicate
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [1; 32]),
            Error::<Test>::NotApproved
        );
        approve(1, 3);
        assert_eq!(Proposals::<Test>::get([1; 32]).unwrap().enact_at, Some(6));
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [1; 32]),
            Error::<Test>::TooEarly
        );
        System::set_block_number(6);
        for who in [1, 2, 3] {
            assert_noop!(
                Governance::execute(RuntimeOrigin::signed(who), [1; 32]),
                Error::<Test>::SeparationRequired
            );
        }
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        assert_eq!(
            Proposals::<Test>::get([1; 32]).unwrap().status,
            Status::Executed
        );
        assert_eq!(ActiveProposals::<Test>::get(), 0);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [1; 32]),
            Error::<Test>::NotApproved
        );
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [1; 32],
                simple(),
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::Duplicate
        );
    });
}
#[test]
fn electorate_threshold_and_delay_are_locked_when_policy_changes() {
    ext().execute_with(|| {
        propose(1, 1, simple());
        let hash = Proposals::<Test>::get([1; 32]).unwrap().payload_hash;
        CouncilMembers::<Test>::put(
            BoundedVec::<_, ConstU32<8>>::try_from(vec![20, 21, 22, 23]).unwrap(),
        );
        ORDINARY_THRESHOLD.set(1);
        ORDINARY_DELAY.set(0);
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(20), [1; 32]),
            Error::<Test>::NotMember
        );
        approve(1, 2);
        assert_eq!(
            Proposals::<Test>::get([1; 32]).unwrap().status,
            Status::Pending
        );
        approve(1, 3);
        let p = Proposals::<Test>::get([1; 32]).unwrap();
        assert_eq!(p.policy.threshold, 2);
        assert_eq!(p.enact_at, Some(5));
        assert_eq!(p.payload_hash, hash);
    });
}
#[test]
fn beneficiary_related_parties_and_protected_accounts_are_recused() {
    ext().execute_with(|| {
        let grant = Action::Grant {
            id: [1; 32],
            pool: 1,
            project: [8; 32],
            beneficiary: 2,
            amount: 7,
            milestone: [7; 32],
        };
        propose(1, 1, grant);
        for who in [2, 4] {
            assert_noop!(
                Governance::approve(RuntimeOrigin::signed(who), [1; 32]),
                Error::<Test>::ConflictOfInterest
            );
        }
        PROTECTED.set(3);
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(3), [1; 32]),
            Error::<Test>::ConflictOfInterest
        );
        approve(1, 5);
        approve(1, 6);
        System::set_block_number(5);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(2), [1; 32]),
            Error::<Test>::ConflictOfInterest
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
    });
}
#[test]
fn bounded_active_proposals_cancel_expire_and_no_replay() {
    ext().execute_with(|| {
        for id in 1..=4 {
            propose(id, 1, simple());
        }
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [5; 32],
                simple(),
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::TooMany
        );
        assert_noop!(
            Governance::cancel(RuntimeOrigin::signed(2), [1; 32], [8; 32]),
            Error::<Test>::NotMember
        );
        assert_ok!(Governance::cancel(
            RuntimeOrigin::signed(1),
            [1; 32],
            [8; 32]
        ));
        assert_eq!(ActiveProposals::<Test>::get(), 3);
        propose(5, 1, simple());
        System::set_block_number(100);
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(2), [2; 32]),
            Error::<Test>::Expired
        );
        assert_ok!(Governance::expire(RuntimeOrigin::signed(99), [2; 32]));
        assert_eq!(ActiveProposals::<Test>::get(), 3);
        assert_noop!(
            Governance::expire(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::NotPending
        );
    });
}
#[test]
fn failed_action_rolls_back_executor_internal_markers_and_proposal() {
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        FAIL_EXECUTOR.set(true);
        assert!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]).is_err());
        assert_eq!(
            Proposals::<Test>::get([1; 32]).unwrap().status,
            Status::Approved
        );
        assert_eq!(ActiveProposals::<Test>::get(), 1);
        assert_eq!(ActiveByTrack::<Test>::get(Track::Emergency), 1);
        assert_eq!(NewWorkPauseUntil::<Test>::get(), 0);
        assert!(ActiveIncident::<Test>::get().is_none());
        assert!(sp_io::storage::get(b"gov:test:executed").is_none());
        FAIL_EXECUTOR.set(false);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        assert!(Governance::new_work_paused());
    });
}
#[test]
fn emergency_is_finite_overlay_and_fast_track_cannot_reset_window() {
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        assert_eq!(NewWorkPauseUntil::<Test>::get(), 10);
        System::set_block_number(5);
        emergency(
            2,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::InvalidPause
        );
        emergency(3, Action::Resume { incident: [3; 32] });
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [3; 32]));
        assert!(!Governance::new_work_paused());
        assert_eq!(EmergencyWindowStart::<Test>::get(), Some(0));
        System::set_block_number(11);
        emergency(
            4,
            Action::EmergencyPause {
                incident: [4; 32],
                duration: 1,
            },
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [4; 32]),
            Error::<Test>::InvalidPause
        );
    });
}
#[test]
fn delayed_stronger_recovery_can_explicitly_rearm_bounded_pause() {
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        major(
            2,
            Action::ExtendEmergency {
                incident: [3; 32],
                duration: 7,
            },
        );
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::TooEarly
        );
        System::set_block_number(10);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [2; 32]));
        assert_eq!(NewWorkPauseUntil::<Test>::get(), 17);
        System::set_block_number(17);
        assert!(!Governance::new_work_paused());
    });
}
#[test]
fn upgrade_requires_exact_preimage_and_failed_validation_rolls_back() {
    ext().execute_with(|| {
        let code = b"reviewed code";
        let hash = sp_io::hashing::blake2_256(code);
        major(
            1,
            Action::UpgradeReview {
                code_hash: hash,
                audit: [1; 32],
                migration: [2; 32],
                rollback: [3; 32],
            },
        );
        System::set_block_number(10);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [1; 32]),
            Error::<Test>::MissingPreimage
        );
        assert_noop!(
            Governance::execute_with_preimage(
                RuntimeOrigin::signed(99),
                [1; 32],
                vec![0].try_into().unwrap()
            ),
            Error::<Test>::WrongPreimage
        );
        FAIL_EXECUTOR.set(true);
        assert!(
            Governance::execute_with_preimage(
                RuntimeOrigin::signed(99),
                [1; 32],
                code.to_vec().try_into().unwrap()
            )
            .is_err()
        );
        assert!(!UpgradeReviews::<Test>::contains_key(hash));
        assert!(sp_io::storage::get(b"gov:test:code").is_none());
        FAIL_EXECUTOR.set(false);
        assert_ok!(Governance::execute_with_preimage(
            RuntimeOrigin::signed(99),
            [1; 32],
            code.to_vec().try_into().unwrap()
        ));
        assert_eq!(UpgradeReviews::<Test>::get(hash), Some([1; 32]));
    });
}
#[test]
fn supply_review_is_distinct_from_concrete_supply_adoption() {
    ext().execute_with(|| {
        major(
            1,
            Action::SupplyReview {
                policy_hash: [5; 32],
                audit: [1; 32],
                migration: [2; 32],
                rollback: [3; 32],
            },
        );
        System::set_block_number(10);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        assert_eq!(SupplyReviews::<Test>::get([5; 32]), Some([1; 32]));
        assert!(!SupplyFreezeApprovals::<Test>::contains_key([5; 32]));
        major(
            2,
            Action::AdoptSupplyFreeze {
                policy_hash: [5; 32],
                cap: 100,
                expected_current_issuance: 80,
                historical_minted_baseline: 90,
                audit: [1; 32],
                migration: [2; 32],
                rollback: [3; 32],
            },
        );
        System::set_block_number(20);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [2; 32]));
        assert_eq!(SupplyFreezeApprovals::<Test>::get([5; 32]), Some([2; 32]));
    });
}
#[test]
fn missing_major_evidence_and_overflow_are_rejected() {
    ext().execute_with(|| {
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [1; 32],
                Action::SupplyReview {
                    policy_hash: [5; 32],
                    audit: [0; 32],
                    migration: [2; 32],
                    rollback: [3; 32]
                },
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::InvalidEvidence
        );
        System::set_block_number(u64::MAX - 1);
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [1; 32],
                simple(),
                [9; 32],
                BoundedVec::default()
            ),
            Error::<Test>::Overflow
        );
    });
}

#[test]
fn adopted_genesis_policy_is_explicit_and_activation_latch_never_falls_back() {
    ext().execute_with(|| {
        assert!(Governance::governance_authority_active());
        assert_eq!(
            AdoptedPolicy::<Test>::policy(Track::Ordinary),
            Some(TrackPolicy {
                threshold: 2,
                delay: 5,
                lifetime: 100
            })
        );
        CouncilMembers::<Test>::kill();
        SafetyMembers::<Test>::kill();
        let _ = AdoptedTrackPolicies::<Test>::clear(6, None);
        assert!(Governance::governance_authority_active());
    });
}
#[test]
fn invalid_genesis_membership_and_policies_are_not_silently_adopted() {
    let invalid = [
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3, 4],
            safety_members: vec![],
            track_policies: vec![],
        },
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![],
            safety_members: vec![],
            track_policies: vec![(
                Track::Ordinary,
                TrackPolicy {
                    threshold: 2,
                    delay: 5,
                    lifetime: 100,
                },
            )],
        },
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3],
            safety_members: vec![],
            track_policies: vec![(
                Track::Ordinary,
                TrackPolicy {
                    threshold: 2,
                    delay: 5,
                    lifetime: 100,
                },
            )],
        },
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3, 4],
            safety_members: vec![],
            track_policies: vec![(
                Track::Ordinary,
                TrackPolicy {
                    threshold: 1,
                    delay: 5,
                    lifetime: 100,
                },
            )],
        },
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3, 4],
            safety_members: vec![],
            track_policies: vec![
                (
                    Track::Ordinary,
                    TrackPolicy {
                        threshold: 2,
                        delay: 5,
                        lifetime: 100,
                    },
                ),
                (
                    Track::Ordinary,
                    TrackPolicy {
                        threshold: 2,
                        delay: 5,
                        lifetime: 100,
                    },
                ),
            ],
        },
    ];
    for genesis in invalid {
        let result = std::panic::catch_unwind(|| {
            let storage = frame_system::GenesisConfig::<Test>::default()
                .build_storage()
                .unwrap();
            sp_io::TestExternalities::new(storage).execute_with(|| genesis.build());
        });
        assert!(result.is_err());
    }
}

#[test]
fn ordinary_proposal_capacity_cannot_starve_independent_safety_track() {
    ext().execute_with(|| {
        for id in 1..=4 {
            propose(id, 1, simple());
        }
        emergency(
            5,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 7,
            },
        );
        assert_eq!(ActiveByTrack::<Test>::get(Track::Ordinary), 4);
        assert_eq!(ActiveByTrack::<Test>::get(Track::Emergency), 1);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [5; 32]));
        assert_eq!(ActiveByTrack::<Test>::get(Track::Emergency), 0);
        assert_eq!(ActiveProposals::<Test>::get(), 4);
    });
}

#[test]
fn corrupt_or_partial_activation_cannot_restore_legacy_authority() {
    ext().execute_with(|| {
        sp_io::storage::set(&GovernanceAuthorityActive::<Test>::hashed_key(), &[255]);
        assert!(Governance::governance_authority_active());
    });
    let storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    sp_io::TestExternalities::new(storage).execute_with(|| {
        assert!(!Governance::governance_authority_active());
        CouncilMembers::<Test>::put(
            BoundedVec::<_, ConstU32<8>>::try_from(vec![1, 2, 3, 4]).unwrap(),
        );
        assert!(Governance::governance_authority_active());
        CouncilMembers::<Test>::kill();
        AdoptedTrackPolicies::<Test>::insert(
            Track::Ordinary,
            TrackPolicy {
                threshold: 2,
                delay: 5,
                lifetime: 100,
            },
        );
        assert!(Governance::governance_authority_active());
        AdoptedTrackPolicies::<Test>::remove(Track::Ordinary);
        sp_io::storage::set(&CouncilMembers::<Test>::hashed_key(), &[255]);
        assert!(Governance::governance_authority_active());
    });
}

#[test]
fn genesis_hook_runs_after_validated_storage_without_default_adoption() {
    ext().execute_with(|| {
        assert_eq!(
            sp_io::storage::get(b"gov:test:genesis-hook")
                .unwrap()
                .to_vec(),
            (6u32, 5u32).encode()
        );
        assert!(SupplyFreezeApprovals::<Test>::iter().next().is_none());
    });
    let storage = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    sp_io::TestExternalities::new(storage).execute_with(|| {
        GenesisConfig::<Test>::default().build();
        <() as GovernanceActions<u64>>::on_genesis();
        assert!(!Governance::governance_authority_active());
        assert!(sp_io::storage::get(b"gov:test:genesis-hook").is_none());
        assert!(SupplyFreezeApprovals::<Test>::iter().next().is_none());
    });
}

#[test]
fn business_actions_bind_evidence_amounts_and_exclude_beneficiaries() {
    ext().execute_with(|| {
        System::set_block_number(1);
        let action = Action::AllocateTeam {
            beneficiary: 2,
            amount: 10,
            evidence: [7; 32],
        };
        assert_eq!(action.track(), Track::Treasury);
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(2),
                [30; 32],
                action.clone(),
                [1; 32],
                vec![].try_into().unwrap()
            ),
            Error::<Test>::ConflictOfInterest
        );
        assert_ok!(Governance::propose(
            RuntimeOrigin::signed(1),
            [30; 32],
            action,
            [1; 32],
            vec![].try_into().unwrap()
        ));
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(2), [30; 32]),
            Error::<Test>::ConflictOfInterest
        );
        assert_ok!(Governance::approve(RuntimeOrigin::signed(3), [30; 32]));
        assert_ok!(Governance::approve(RuntimeOrigin::signed(4), [30; 32]));
        System::set_block_number(6);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(2), [30; 32]),
            Error::<Test>::ConflictOfInterest
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(5), [30; 32]));
        for (n, action) in [
            Action::AllocateTeam {
                beneficiary: 50,
                amount: 10,
                evidence: [1; 32],
            },
            Action::AllocateTeam {
                beneficiary: 20,
                amount: 0,
                evidence: [1; 32],
            },
            Action::AttestCommercial {
                job: [1; 32],
                spec_hash: [2; 32],
                net_fee: 1,
                evidence: [0; 32],
            },
            Action::AttestSession {
                session: 1,
                pool: 2,
                recipients: vec![(20, 1)].try_into().unwrap(),
                evidence: [1; 32],
            },
            Action::AttestSession {
                session: 1,
                pool: 3,
                recipients: vec![(20, 1), (20, 2)].try_into().unwrap(),
                evidence: [1; 32],
            },
            Action::AttestSession {
                session: 1,
                pool: 3,
                recipients: vec![(50, 1)].try_into().unwrap(),
                evidence: [1; 32],
            },
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                Governance::propose(
                    RuntimeOrigin::signed(1),
                    [40 + n as u8; 32],
                    action,
                    [1; 32],
                    vec![].try_into().unwrap()
                )
                .is_err()
            );
        }
    });
}

#[test]
fn session_all_beneficiaries_recuse_and_seal_lists_are_bounded_and_unique() {
    ext().execute_with(|| {
        System::set_block_number(1);
        let action = Action::AttestSession {
            session: 7,
            pool: 3,
            recipients: vec![(2, 10), (3, 20)].try_into().unwrap(),
            evidence: [1; 32],
        };
        assert_ok!(Governance::propose(
            RuntimeOrigin::signed(1),
            [60; 32],
            action,
            [1; 32],
            vec![].try_into().unwrap()
        ));
        for who in [2, 3] {
            assert_noop!(
                Governance::approve(RuntimeOrigin::signed(who), [60; 32]),
                Error::<Test>::ConflictOfInterest
            );
        }
        for who in [4, 5] {
            assert_ok!(Governance::approve(RuntimeOrigin::signed(who), [60; 32]));
        }
        System::set_block_number(6);
        assert_ok!(Governance::execute(RuntimeOrigin::signed(6), [60; 32]));
        for jobs in [vec![], vec![[1; 32], [1; 32]], vec![[0; 32]]] {
            assert_noop!(
                Governance::propose(
                    RuntimeOrigin::signed(1),
                    [61; 32],
                    Action::SealDeliveryPeriod {
                        period: 0,
                        jobs: jobs.try_into().unwrap(),
                        budget: 10,
                        evidence: [1; 32]
                    },
                    [1; 32],
                    vec![].try_into().unwrap()
                ),
                Error::<Test>::InvalidEvidence
            );
        }
        assert!(BoundedVec::<[u8; 32], ConstU32<64>>::try_from(vec![[1; 32]; 65]).is_err());
    });
}

#[test]
fn oversized_action_is_rejected_before_proposal_or_approval_can_lock_it() {
    ext().execute_with(|| {
        System::set_block_number(1);
        assert_noop!(
            Governance::propose(
                RuntimeOrigin::signed(1),
                [70; 32],
                Action::NewOrderParameter { key: 999, value: 1 },
                [1; 32],
                vec![].try_into().unwrap()
            ),
            Error::<Test>::ActionTooHeavy
        );
        assert!(!Proposals::<Test>::contains_key([70; 32]));
        assert_eq!(ActiveProposals::<Test>::get(), 0);
    });
}

#[test]
fn preimage_entry_rejects_business_before_expensive_related_party_reads() {
    ext().execute_with(|| {
        System::set_block_number(1);
        assert_ok!(Governance::propose(
            RuntimeOrigin::signed(1),
            [71; 32],
            Action::AllocateTeam {
                beneficiary: 20,
                amount: 10,
                evidence: [1; 32]
            },
            [1; 32],
            vec![].try_into().unwrap()
        ));
        for who in [2, 3] {
            assert_ok!(Governance::approve(RuntimeOrigin::signed(who), [71; 32]));
        }
        System::set_block_number(6);
        let reads = REVIEW_READS.get();
        assert_noop!(
            Governance::execute_with_preimage(
                RuntimeOrigin::signed(4),
                [71; 32],
                vec![1].try_into().unwrap()
            ),
            Error::<Test>::WrongPreimage
        );
        assert_eq!(REVIEW_READS.get(), reads);
    });
}

#[test]
fn non_member_recipients_do_not_overflow_conflicts_and_cannot_self_execute() {
    ext().execute_with(|| {
        System::set_block_number(1);
        // 12 recipients exceeds MaxMembers (8): 1 council member (2) + 11 non-members.
        let mut recipients: Vec<(u64, u128)> = vec![(2, 10)];
        for acct in 101u64..=111 {
            recipients.push((acct, 5));
        }
        let action = Action::AttestSession {
            session: 9,
            pool: 3,
            recipients: recipients.try_into().unwrap(),
            evidence: [2; 32],
        };
        assert_ok!(Governance::propose(
            RuntimeOrigin::signed(1),
            [80; 32],
            action,
            [1; 32],
            BoundedVec::default()
        ));
        let p = Proposals::<Test>::get([80; 32]).unwrap();
        assert_eq!(p.conflicts.into_inner(), vec![2]);
        assert_noop!(
            Governance::approve(RuntimeOrigin::signed(2), [80; 32]),
            Error::<Test>::ConflictOfInterest
        );
        approve(80, 3);
        approve(80, 4);
        System::set_block_number(6);
        // Non-member recipient is still barred from executing its own payout.
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(101), [80; 32]),
            Error::<Test>::ConflictOfInterest
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(5), [80; 32]));
    });
}

#[test]
fn protected_accounts_rechecked_against_proposer_and_approvals_at_execute() {
    for become_protected in [1u64, 2u64] {
        ext().execute_with(|| {
            System::set_block_number(1);
            ready(81, simple());
            System::set_block_number(6);
            PROTECTED.set(become_protected);
            assert_noop!(
                Governance::execute(RuntimeOrigin::signed(99), [81; 32]),
                Error::<Test>::ConflictOfInterest
            );
            assert_eq!(
                Proposals::<Test>::get([81; 32]).unwrap().status,
                Status::Approved
            );
        });
    }
}

#[test]
fn genesis_rejects_emergency_without_recovery_and_overlapping_councils() {
    let invalid = [
        // Emergency without Recovery would allow irreversible HaltRewards bricking.
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3, 4],
            safety_members: vec![11, 12, 13, 14],
            track_policies: vec![
                (
                    Track::Ordinary,
                    TrackPolicy {
                        threshold: 2,
                        delay: 5,
                        lifetime: 100,
                    },
                ),
                (
                    Track::Emergency,
                    TrackPolicy {
                        threshold: 2,
                        delay: 0,
                        lifetime: 100,
                    },
                ),
            ],
        },
        // Overlapping council_members and safety_members (account 4 in both).
        GenesisConfig::<Test> {
            rewards_halted: false,
            council_members: vec![1, 2, 3, 4, 5],
            safety_members: vec![4, 12, 13, 14],
            track_policies: vec![
                (
                    Track::Ordinary,
                    TrackPolicy {
                        threshold: 2,
                        delay: 5,
                        lifetime: 100,
                    },
                ),
                (
                    Track::Emergency,
                    TrackPolicy {
                        threshold: 2,
                        delay: 0,
                        lifetime: 100,
                    },
                ),
                (
                    Track::Recovery,
                    TrackPolicy {
                        threshold: 3,
                        delay: 10,
                        lifetime: 100,
                    },
                ),
            ],
        },
    ];
    for genesis in invalid {
        let result = std::panic::catch_unwind(|| {
            let storage = frame_system::GenesisConfig::<Test>::default()
                .build_storage()
                .unwrap();
            sp_io::TestExternalities::new(storage).execute_with(|| genesis.build());
        });
        assert!(result.is_err());
    }
}

#[test]
fn extend_emergency_requires_active_pause_and_max_pause_bound() {
    // Cannot extend after Resume cleared NewWorkPauseUntil.
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        major(
            2,
            Action::ExtendEmergency {
                incident: [3; 32],
                duration: 5,
            },
        );
        System::set_block_number(5);
        emergency(3, Action::Resume { incident: [3; 32] });
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [3; 32]));
        System::set_block_number(10);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::InvalidPause
        );
    });

    // Cannot extend strictly after the pause window expired.
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        major(
            2,
            Action::ExtendEmergency {
                incident: [3; 32],
                duration: 5,
            },
        );
        System::set_block_number(11);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::InvalidPause
        );
    });

    // Cannot extend with duration > proposal.max_pause.
    ext().execute_with(|| {
        emergency(
            1,
            Action::EmergencyPause {
                incident: [3; 32],
                duration: 10,
            },
        );
        assert_ok!(Governance::execute(RuntimeOrigin::signed(99), [1; 32]));
        major(
            2,
            Action::ExtendEmergency {
                incident: [3; 32],
                duration: 7,
            },
        );
        Proposals::<Test>::mutate([2; 32], |p| {
            p.as_mut().unwrap().max_pause = 5;
        });
        System::set_block_number(10);
        assert_noop!(
            Governance::execute(RuntimeOrigin::signed(99), [2; 32]),
            Error::<Test>::InvalidPause
        );
    });
}

#[test]
fn execute_with_preimage_uses_operational_class_and_realistic_weight() {
    use frame_support::dispatch::GetDispatchInfo;
    let info = Call::<Test>::execute_with_preimage {
        id: [1; 32],
        code: vec![1u8; 64].try_into().unwrap(),
    }
    .get_dispatch_info();
    assert_eq!(info.class, DispatchClass::Operational);
    assert!(info.call_weight.ref_time() >= 250_000_000 + 64 * 2_000);
    assert!(info.call_weight.proof_size() >= 32_000 + 64);
}
