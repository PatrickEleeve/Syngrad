//! Explicit, bounded governance adapters; no production policy is adopted here.
use crate::{
    AccountId, Balances, ComputeEconomics, ComputeGovernance, ComputeSettlement, Runtime,
    RuntimeOrigin, System, pallet_compute_economics, pallet_compute_governance,
    pallet_compute_settlement,
};
use codec::DecodeAll;
use frame_support::{
    storage::StoragePrefixedMap,
    traits::{Contains, Get},
};
use pallet_compute_governance::{Action, GovernanceActions, Track};
use sp_core::H256;
use sp_runtime::{DispatchError, DispatchResult};

pub struct ComputeAdmissionGate;
impl Get<bool> for ComputeAdmissionGate {
    fn get() -> bool {
        !ComputeGovernance::new_work_paused()
    }
}

pub struct ProtectedComputeAccounts;
impl Contains<AccountId> for ProtectedComputeAccounts {
    fn contains(account: &AccountId) -> bool {
        account == &ComputeSettlement::escrow_account()
            || account == &ComputeSettlement::bond_account()
            || account == &ComputeSettlement::dispute_account()
            || account == &crate::ComputeRiskAccount::get()
            || (0..=pallet_compute_economics::PROTOCOL_REVENUE)
                .any(|pool| account == &ComputeEconomics::account(pool))
    }
}

pub struct ComputeGovernanceExecutor;
impl GovernanceActions<AccountId> for ComputeGovernanceExecutor {
    fn on_genesis() {
        if !ComputeGovernance::governance_authority_active() {
            return;
        }
        assert_eq!(
            System::block_number(),
            0,
            "supply provenance requires fresh genesis"
        );
        let ed = <Runtime as pallet_balances::Config>::ExistentialDeposit::get();
        let mut total = 0u128;
        // Genesis construction is off-chain, so this complete scan does not
        // hide unbounded work inside an on-chain dispatchable or migration.
        // Typed iterators skip undecodable cells. Inspect raw keys and decode
        // fully instead: corrupt/unknown accounts must never disappear from
        // the supply audit or be treated as a zero/default balance.
        let prefix = frame_system::Account::<Runtime>::final_prefix();
        assert!(
            !sp_io::storage::exists(&prefix),
            "malformed genesis account prefix cell"
        );
        let mut cursor = prefix.to_vec();
        while let Some(key) = sp_io::storage::next_key(&cursor) {
            if !key.starts_with(&prefix) {
                break;
            }
            assert!(
                key.len() >= prefix.len() + 16,
                "malformed genesis account key"
            );
            let who = AccountId::decode_all(&mut &key[prefix.len() + 16..])
                .expect("undecodable genesis account key");
            assert_eq!(
                frame_system::Account::<Runtime>::hashed_key_for(who),
                key,
                "noncanonical genesis account key"
            );
            let raw = sp_io::storage::get(&key).expect("genesis account cell disappeared");
            let account = frame_system::AccountInfo::<
                crate::Nonce,
                pallet_balances::AccountData<u128>,
            >::decode_all(&mut &raw[..])
            .expect("undecodable genesis account value");
            cursor = key;
            let data = account.data;
            assert!(
                data.flags.is_new_logic(),
                "legacy balances logic cannot receive fresh-genesis provenance"
            );
            if data.free >= ed || data.reserved > 0 || data.frozen > 0 || account.consumers > 0 {
                assert!(
                    account.providers > 0,
                    "genesis balance/consumer lacks provider reference"
                );
            }
            if data.reserved > 0 || data.frozen > 0 {
                assert!(
                    account.consumers > 0,
                    "genesis reserved/frozen balance lacks consumer reference"
                );
            }
            let value = data
                .free
                .checked_add(data.reserved)
                .expect("genesis account balance overflow");
            total = total
                .checked_add(value)
                .expect("genesis aggregate balance overflow");
        }
        assert_eq!(
            total,
            Balances::total_issuance(),
            "genesis account balances differ from total issuance"
        );
        crate::compute_supply::mark_fresh_genesis_verified()
            .expect("fresh governed genesis provenance");
    }
    fn execute(_proposal: [u8; 32], track: Track, action: &Action<AccountId>) -> DispatchResult {
        if track != action.track() {
            return Err(DispatchError::Other("GovernanceTrackMismatch"));
        }
        let root = RuntimeOrigin::root();
        match action {
            Action::NewOrderParameter { key: 1, value } if *value <= 1 => {
                // Baseline admission only. Governance and legacy emergency
                // overlays remain independent, so enable cannot clear a pause.
                pallet_compute_settlement::Enabled::<Runtime>::put(*value == 1);
                Ok(())
            }
            Action::Budget { pool, year, amount } => {
                ComputeEconomics::approve_budget(root, *pool, *year, *amount)
            }
            Action::Grant {
                id,
                pool,
                project,
                beneficiary,
                amount,
                milestone,
            } => {
                if ComputeGovernance::new_work_paused() {
                    return Err(DispatchError::Other("ComputeNewGrantsPaused"));
                }
                ComputeEconomics::approve_grant(
                    root,
                    *id,
                    *pool,
                    *project,
                    beneficiary.clone(),
                    *amount,
                    *milestone,
                )
            }
            Action::EmergencyPause { .. }
            | Action::ExtendEmergency { .. }
            | Action::Resume { .. }
            | Action::SupplyReview { .. } => Ok(()),
            Action::AdoptSupplyFreeze {
                policy_hash,
                cap,
                expected_current_issuance,
                historical_minted_baseline,
                audit,
                migration,
                rollback,
            } => crate::compute_supply::adopt(
                H256::from(*policy_hash),
                *cap,
                *expected_current_issuance,
                *historical_minted_baseline,
                H256::from(*audit),
                H256::from(*migration),
                H256::from(*rollback),
            ),
            _ => Err(DispatchError::Other("UnsupportedGovernanceAction")),
        }
    }
    fn execute_upgrade(
        _proposal: [u8; 32],
        action: &Action<AccountId>,
        code: &[u8],
    ) -> DispatchResult {
        match action {
            Action::UpgradeReview { code_hash, .. }
                if sp_io::hashing::blake2_256(code) == *code_hash =>
            {
                // Only the pallet's executed, delayed, exact-preimage path
                // reaches this adapter; raw Sudo/System upgrade paths are gated.
                System::set_code(RuntimeOrigin::root(), code.to_vec())
                    .map(|_| ())
                    .map_err(|error| error.error)
            }
            _ => Err(DispatchError::Other("GovernanceUpgradePreimageMismatch")),
        }
    }
}

impl pallet_compute_governance::Config for Runtime {
    type Policy = pallet_compute_governance::AdoptedPolicy<Runtime>;
    type ProtectedAccounts = ProtectedComputeAccounts;
    type ActionExecutor = ComputeGovernanceExecutor;
    type MaxMembers = frame_support::traits::ConstU32<64>;
    type MaxActiveProposals = frame_support::traits::ConstU32<128>;
    type MaxPauseBlocks = frame_support::traits::ConstU64<43_200>;
    type MaxUpgradeBytes = frame_support::traits::ConstU32<4_194_304>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::{Decode, Encode};
    use frame_support::{assert_noop, assert_ok};
    use pallet_compute_governance::{GovernancePolicy, TrackPolicy};
    use sp_runtime::BuildStorage;

    fn account(n: u8) -> AccountId {
        AccountId::new([n; 32])
    }
    fn ext(active: bool) -> sp_io::TestExternalities {
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(account(1), 1000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        if active {
            pallet_compute_governance::GenesisConfig::<Runtime> {
                council_members: (1..=5).map(account).collect(),
                safety_members: vec![],
                track_policies: vec![
                    (
                        Track::Ordinary,
                        TrackPolicy {
                            threshold: 2,
                            delay: 2,
                            lifetime: 20,
                        },
                    ),
                    (
                        Track::Supply,
                        TrackPolicy {
                            threshold: 3,
                            delay: 4,
                            lifetime: 30,
                        },
                    ),
                ],
            }
            .assimilate_storage(&mut storage)
            .unwrap();
        } else {
            pallet_compute_governance::GenesisConfig::<Runtime>::default()
                .assimilate_storage(&mut storage)
                .unwrap();
        }
        storage.into()
    }
    #[test]
    fn defaults_do_not_adopt_governance_or_supply() {
        ext(false).execute_with(|| {
            assert!(!ComputeGovernance::governance_authority_active());
            assert!(!crate::compute_supply::active());
            assert!(!crate::compute_supply::FreshGenesisVerified::exists());
            assert!(
                pallet_compute_governance::AdoptedPolicy::<Runtime>::policy(Track::Ordinary)
                    .is_none()
            );
            assert!(ProtectedComputeAccounts::contains(
                &ComputeEconomics::account(0)
            ));
            assert!(ProtectedComputeAccounts::contains(
                &ComputeSettlement::escrow_account()
            ));
        });
    }
    #[test]
    fn signed_delayed_governance_updates_new_admission_without_issuance() {
        ext(true).execute_with(|| {
            System::set_block_number(1);
            let issuance = Balances::total_issuance();
            assert_ok!(ComputeGovernance::propose(
                RuntimeOrigin::signed(account(1)),
                [1; 32],
                Action::NewOrderParameter { key: 1, value: 1 },
                [2; 32],
                vec![].try_into().unwrap()
            ));
            assert_ok!(ComputeGovernance::approve(
                RuntimeOrigin::signed(account(2)),
                [1; 32]
            ));
            assert_ok!(ComputeGovernance::approve(
                RuntimeOrigin::signed(account(3)),
                [1; 32]
            ));
            System::set_block_number(3);
            assert_ok!(ComputeGovernance::execute(
                RuntimeOrigin::signed(account(4)),
                [1; 32]
            ));
            assert!(pallet_compute_settlement::Enabled::<Runtime>::get());
            assert_eq!(issuance, Balances::total_issuance());
            assert_eq!(
                crate::RuntimeCall::ComputeGovernance(pallet_compute_governance::Call::execute {
                    id: [1; 32]
                })
                .encode()[0],
                18
            );
        });
    }

    fn supply_action() -> Action<AccountId> {
        Action::AdoptSupplyFreeze {
            policy_hash: [1; 32],
            cap: 1000,
            expected_current_issuance: 1000,
            historical_minted_baseline: 1000,
            audit: [2; 32],
            migration: [3; 32],
            rollback: [4; 32],
        }
    }
    fn approve_supply(id: [u8; 32]) {
        assert_ok!(ComputeGovernance::propose(
            RuntimeOrigin::signed(account(1)),
            id,
            supply_action(),
            [9; 32],
            vec![].try_into().unwrap()
        ));
        for voter in 2..=3 {
            assert_ok!(ComputeGovernance::approve(
                RuntimeOrigin::signed(account(voter)),
                id
            ));
        }
        assert!(ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), id).is_err());
        assert!(!crate::compute_supply::active());
        assert_ok!(ComputeGovernance::approve(
            RuntimeOrigin::signed(account(4)),
            id
        ));
    }

    #[test]
    fn fresh_genesis_signed_supply_vote_delay_and_execute_never_issue_currency() {
        ext(true).execute_with(|| {
            let proof = crate::compute_supply::FreshGenesisVerified::get().unwrap();
            assert_eq!(proof.issuance, 1000);
            assert!(!crate::compute_supply::active());
            let balances: Vec<_> = (1..=5)
                .map(|n| Balances::free_balance(account(n)))
                .collect();
            System::set_block_number(1);
            let id = [11; 32];
            approve_supply(id);
            assert!(ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), id).is_err());
            assert!(!crate::compute_supply::active());
            System::set_block_number(4);
            assert!(ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), id).is_err());
            System::set_block_number(5);
            use sp_runtime::traits::Dispatchable;
            assert_ok!(
                crate::RuntimeCall::ComputeGovernance(pallet_compute_governance::Call::execute {
                    id
                })
                .dispatch(RuntimeOrigin::signed(account(5)))
            );
            let policy = crate::compute_supply::adopted_policy().unwrap();
            assert_eq!(policy.adopted_issuance, 1000);
            assert_eq!(policy.approved_snapshot_ceiling, 1000);
            assert_eq!(policy.lifetime_minted_baseline, 1000);
            assert_eq!(policy.adopted_at, 5);
            assert_eq!(Balances::total_issuance(), 1000);
            assert_eq!(
                (1..=5)
                    .map(|n| Balances::free_balance(account(n)))
                    .collect::<Vec<_>>(),
                balances
            );
            assert!(ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), id).is_err());
            assert_eq!(crate::compute_supply::adopted_policy(), Some(policy));
        });
    }

    #[test]
    fn legacy_without_marker_cannot_adopt_even_after_real_vote_and_delay() {
        ext(true).execute_with(|| {
            // State of a legacy network that adopted governance only during a
            // separately audited runtime migration, without fresh provenance.
            crate::compute_supply::FreshGenesisVerified::kill();
            System::set_block_number(1);
            let id = [12; 32];
            approve_supply(id);
            System::set_block_number(5);
            assert_noop!(
                ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), id),
                DispatchError::Other("SupplyFreshGenesisAuditRequired")
            );
            assert!(!crate::compute_supply::active());
            assert_eq!(Balances::total_issuance(), 1000);
            assert_eq!(Balances::free_balance(account(1)), 1000);
            assert!(crate::compute_supply::mark_fresh_genesis_verified().is_err());
        });
        ext(false).execute_with(|| {
            System::set_block_number(1);
            assert!(
                ComputeGovernance::propose(
                    RuntimeOrigin::signed(account(1)),
                    [13; 32],
                    supply_action(),
                    [9; 32],
                    vec![].try_into().unwrap()
                )
                .is_err()
            );
            assert!(!crate::compute_supply::FreshGenesisVerified::exists());
            assert!(!crate::compute_supply::active());
        });
    }

    #[test]
    fn genesis_audit_rejects_legacy_flags_references_mismatch_and_overflow() {
        for case in 0..7 {
            ext(false).execute_with(|| {
                pallet_compute_governance::GovernanceAuthorityActive::<Runtime>::put(true);
                frame_system::Account::<Runtime>::mutate(account(1), |entry| match case {
                    0 => {
                        entry.data.flags =
                            pallet_balances::ExtraFlags::decode(&mut &0u128.encode()[..]).unwrap()
                    }
                    1 => entry.providers = 0,
                    2 => entry.data.free = 1001,
                    3 => {
                        entry.data.free = 990;
                        entry.data.reserved = 10;
                        entry.consumers = 0;
                    }
                    4 => entry.data.free = u128::MAX,
                    5 | 6 => {}
                    _ => unreachable!(),
                });
                if case == 4 {
                    let mut second = frame_system::Account::<Runtime>::get(account(1));
                    second.data.free = 1001;
                    frame_system::Account::<Runtime>::insert(account(2), second);
                }
                if case == 5 {
                    sp_io::storage::set(
                        &frame_system::Account::<Runtime>::hashed_key_for(account(2)),
                        &[255],
                    );
                }
                if case == 6 {
                    let mut malformed =
                        frame_system::Account::<Runtime>::hashed_key_for(account(2));
                    malformed[32] ^= 1;
                    let encoded = frame_system::Account::<Runtime>::get(account(1)).encode();
                    sp_io::storage::set(&malformed, &encoded);
                }
                assert!(std::panic::catch_unwind(ComputeGovernanceExecutor::on_genesis).is_err());
                assert!(!crate::compute_supply::FreshGenesisVerified::exists());
                assert!(!crate::compute_supply::active());
            });
        }
    }
}
