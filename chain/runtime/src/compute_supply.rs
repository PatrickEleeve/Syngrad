//! Opt-in, one-time fixed-supply regime for this audited runtime composition.
//!
//! No candidate supply is approved by this module and adoption never mints.
//! The typed, delayed governance executor is its only production caller.
//! External Root can currently be obtained only through Sudo, whose complete
//! nested call is inspected BEFORE its signed outer dispatch bypasses filters.
//! Trusted Rust code and a future authorized runtime replacement can still
//! change these rules; this is not a hook inside pallet-balances itself.

use codec::{Decode, Encode, MaxEncodedLen};
use frame_support::{
    pallet_prelude::OptionQuery,
    storage::types::StorageValue,
    traits::{Contains, Currency, StorageInstance},
};
use sp_core::H256;
use sp_runtime::DispatchError;

use crate::{Balances, RuntimeCall, System};

pub const MAX_SUDO_DEPTH: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode, MaxEncodedLen)]
pub struct Adoption {
    pub version: u8,
    pub policy_hash: H256,
    pub cap: u128,
    pub adopted_issuance: u128,
    /// Approved pre-vote issuance ceiling; intervening burns do not stale adoption.
    pub approved_snapshot_ceiling: u128,
    /// Audited gross historical issuance. Current supply alone cannot recover
    /// prior mint/burn history; adoption must explicitly attest this baseline.
    pub lifetime_minted_baseline: u128,
    pub audit: H256,
    pub migration: H256,
    pub rollback: H256,
    pub adopted_at: u64,
}

pub struct AdoptionPrefix;
impl StorageInstance for AdoptionPrefix {
    fn pallet_prefix() -> &'static str {
        "ComputeSupply"
    }
    const STORAGE_PREFIX: &'static str = "FixedSupplyAdoptionV1";
}
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode, MaxEncodedLen)]
pub struct GenesisProvenance {
    pub version: u8,
    pub issuance: u128,
}
pub struct GenesisProvenancePrefix;
impl StorageInstance for GenesisProvenancePrefix {
    fn pallet_prefix() -> &'static str {
        "ComputeSupply"
    }
    const STORAGE_PREFIX: &'static str = "FreshGovernedGenesisV1";
}
pub type FreshGenesisVerified =
    StorageValue<GenesisProvenancePrefix, GenesisProvenance, OptionQuery>;

/// Only the fresh-governed-genesis callback may call this, AFTER checking all
/// account flags, references, and aggregate free+reserved against issuance.
/// No dispatchable, runtime migration, or late council adoption stamps it.
pub(crate) fn mark_fresh_genesis_verified() -> Result<(), DispatchError> {
    if System::block_number() != 0
        || !crate::ComputeGovernance::governance_authority_active()
        || FreshGenesisVerified::exists()
        || active()
    {
        return Err(DispatchError::Other("SupplyGenesisProvenanceNotFresh"));
    }
    FreshGenesisVerified::put(GenesisProvenance {
        version: 1,
        issuance: <Balances as Currency<crate::AccountId>>::total_issuance(),
    });
    Ok(())
}

/// Stable raw storage key: twox128(ComputeSupply) ++ twox128(FixedSupplyAdoptionV1).
/// There is intentionally no reset/update/migrate-baseline dispatchable.
pub type AdoptedPolicy = StorageValue<AdoptionPrefix, Adoption, OptionQuery>;

pub fn adopted_policy() -> Option<Adoption> {
    AdoptedPolicy::get().filter(|p| {
        p.version == 1
            && p.cap > 0
            && p.adopted_issuance <= p.approved_snapshot_ceiling
            && p.approved_snapshot_ceiling <= p.lifetime_minted_baseline
            && p.lifetime_minted_baseline <= p.cap
            && [p.policy_hash, p.audit, p.migration, p.rollback]
                .iter()
                .all(|h| *h != H256::zero())
    })
}

/// Missing means disabled. Existing but undecodable policy remains locked:
/// corrupt/unknown storage must never silently reopen privileged mint paths.
pub fn active() -> bool {
    AdoptedPolicy::exists()
}

/// Internal trusted executor entry point, not an externally callable origin.
/// The governance action must bind ALL arguments before its higher threshold
/// vote and delay; calling this function must not be exposed through Root/Sudo.
#[allow(clippy::too_many_arguments)]
pub fn adopt(
    policy_hash: H256,
    cap: u128,
    expected_current_issuance: u128,
    historical_minted_baseline: u128,
    audit: H256,
    migration: H256,
    rollback: H256,
) -> Result<(), DispatchError> {
    if active() {
        return Err(DispatchError::Other("SupplyAlreadyAdopted"));
    }
    if cap == 0
        || [policy_hash, audit, migration, rollback]
            .iter()
            .any(|h| *h == H256::zero())
    {
        return Err(DispatchError::Other("SupplyUnapprovedOrIncomplete"));
    }
    let provenance = FreshGenesisVerified::get()
        .filter(|p| p.version == 1)
        .ok_or(DispatchError::Other("SupplyFreshGenesisAuditRequired"))?;
    if historical_minted_baseline < provenance.issuance
        || expected_current_issuance > provenance.issuance
    {
        return Err(DispatchError::Other("SupplyGenesisBaselineInvalid"));
    }
    let issuance = <Balances as Currency<crate::AccountId>>::total_issuance();
    if issuance > expected_current_issuance {
        return Err(DispatchError::Other("SupplySnapshotChanged"));
    }
    if historical_minted_baseline < expected_current_issuance || historical_minted_baseline > cap {
        return Err(DispatchError::Other("SupplyHistoricalBaselineInvalid"));
    }
    // No arithmetic additions, balance writes, transfers or issuance occur.
    AdoptedPolicy::put(Adoption {
        version: 1,
        policy_hash,
        cap,
        adopted_issuance: issuance,
        approved_snapshot_ceiling: expected_current_issuance,
        lifetime_minted_baseline: historical_minted_baseline,
        audit,
        migration,
        rollback,
        adopted_at: System::block_number(),
    });
    Ok(())
}

/// Post-adoption burns are observational only and never create mint headroom.
/// A larger observed issuance or invalid policy is an invariant error, not zero.
pub fn post_adoption_burned() -> Result<Option<u128>, DispatchError> {
    if !active() {
        return Ok(None);
    }
    let policy = adopted_policy().ok_or(DispatchError::Other("SupplyPolicyUnverifiable"))?;
    let issuance = <Balances as Currency<crate::AccountId>>::total_issuance();
    policy
        .adopted_issuance
        .checked_sub(issuance)
        .map(Some)
        .ok_or(DispatchError::Other("SupplyIssuanceIncreased"))
}

/// Runtime BaseCallFilter, not merely a helper to be optionally called by users.
/// Nested sudo is bounded and inspected before its outer signed dispatch.
/// An authorized typed governance upgrade is implemented separately by an
/// exact-code-hash executor; raw System/Sudo upgrades are blocked here.
pub struct FixedSupplyFilter;
impl Contains<RuntimeCall> for FixedSupplyFilter {
    fn contains(call: &RuntimeCall) -> bool {
        if !supply_namespace_safe(call, 0) {
            return false;
        }
        if crate::ComputeGovernance::governance_authority_active()
            && (matches!(call, RuntimeCall::Sudo(_)) || code_upgrade(call))
        {
            return false;
        }
        !active() || allowed(call, 0)
    }
}

// These namespaces did not exist in the legacy interface. Protect them even
// before adoption so a still-enabled legacy Sudo cannot forge genesis evidence
// or install/reset the freeze by raw storage instead of the typed policy path.
fn supply_namespace_safe(call: &RuntimeCall, depth: u8) -> bool {
    if depth > MAX_SUDO_DEPTH {
        return false;
    }
    match call {
        RuntimeCall::System(frame_system::Call::set_storage { items }) => {
            let prefix = AdoptionPrefix::pallet_prefix_hash();
            items.iter().all(|(key, _)| !key.starts_with(&prefix))
        }
        RuntimeCall::System(frame_system::Call::kill_storage { keys }) => {
            let prefix = AdoptionPrefix::pallet_prefix_hash();
            keys.iter().all(|key| !key.starts_with(&prefix))
        }
        RuntimeCall::System(frame_system::Call::kill_prefix { prefix, .. }) => {
            let supply = AdoptionPrefix::pallet_prefix_hash();
            !prefix.starts_with(&supply) && !supply.starts_with(prefix)
        }
        RuntimeCall::Sudo(
            pallet_sudo::Call::sudo { call }
            | pallet_sudo::Call::sudo_unchecked_weight { call, .. }
            | pallet_sudo::Call::sudo_as { call, .. },
        ) => supply_namespace_safe(call, depth + 1),
        _ => true,
    }
}

fn code_upgrade(call: &RuntimeCall) -> bool {
    matches!(
        call,
        RuntimeCall::System(
            frame_system::Call::set_code { .. }
                | frame_system::Call::set_code_without_checks { .. }
                | frame_system::Call::authorize_upgrade { .. }
                | frame_system::Call::authorize_upgrade_without_checks { .. }
                | frame_system::Call::apply_authorized_upgrade { .. }
        )
    )
}

fn allowed(call: &RuntimeCall, depth: u8) -> bool {
    if depth > MAX_SUDO_DEPTH {
        return false;
    }
    match call {
        RuntimeCall::Balances(
            pallet_balances::Call::force_set_balance { .. }
            | pallet_balances::Call::force_adjust_total_issuance { .. },
        ) => false,
        RuntimeCall::System(
            frame_system::Call::set_storage { .. }
            | frame_system::Call::kill_storage { .. }
            | frame_system::Call::kill_prefix { .. }
            | frame_system::Call::set_code { .. }
            | frame_system::Call::set_code_without_checks { .. }
            | frame_system::Call::authorize_upgrade { .. }
            | frame_system::Call::authorize_upgrade_without_checks { .. }
            | frame_system::Call::apply_authorized_upgrade { .. },
        ) => false,
        RuntimeCall::Sudo(
            pallet_sudo::Call::sudo { call }
            | pallet_sudo::Call::sudo_unchecked_weight { call, .. }
            | pallet_sudo::Call::sudo_as { call, .. },
        ) => allowed(call, depth + 1),
        // All other currently composed pallets have been audited: funded
        // transfers/reserves/slashes only; no generic RuntimeCall dispatch.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountId, Runtime, RuntimeOrigin};
    use alloc::{boxed::Box, vec};
    use frame_support::assert_ok;
    use sp_runtime::{AccountId32, traits::Dispatchable};

    fn account() -> AccountId {
        AccountId32::new([1; 32])
    }
    fn seed(value: u128) {
        drop(<Balances as Currency<AccountId>>::make_free_balance_be(
            &account(),
            value,
        ));
        pallet_sudo::Key::<Runtime>::put(account());
        // Test-only provenance fixture for standalone filter tests; production
        // stamps only in the fresh-governed-genesis validated callback.
        FreshGenesisVerified::put(GenesisProvenance {
            version: 1,
            issuance: value,
        });
    }
    fn activate(cap: u128) {
        let current = Balances::total_issuance();
        assert_ok!(adopt(
            H256::repeat_byte(1),
            cap,
            current,
            current,
            H256::repeat_byte(2),
            H256::repeat_byte(3),
            H256::repeat_byte(4)
        ));
    }
    fn force(value: u128) -> RuntimeCall {
        RuntimeCall::Balances(pallet_balances::Call::force_set_balance {
            who: account().into(),
            new_free: value,
        })
    }
    fn sudo(call: RuntimeCall) -> RuntimeCall {
        RuntimeCall::Sudo(pallet_sudo::Call::sudo {
            call: Box::new(call),
        })
    }
    fn remark() -> RuntimeCall {
        RuntimeCall::System(frame_system::Call::remark { remark: vec![] })
    }

    #[test]
    fn default_disabled_and_adoption_mints_nothing() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            assert!(!active());
            assert!(FixedSupplyFilter::contains(&sudo(force(200))));
            assert_eq!(post_adoption_burned(), Ok(None));
            activate(100);
            assert!(active());
            assert_eq!(Balances::total_issuance(), 100);
            assert_eq!(adopted_policy().unwrap().lifetime_minted_baseline, 100);
            assert_eq!(post_adoption_burned(), Ok(Some(0)));
        });
    }

    #[test]
    fn stale_snapshot_incomplete_audit_and_cap_boundary_are_atomic() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            let h = H256::repeat_byte(1);
            for (cap, snapshot, baseline, hash) in [
                (99, 100, 100, h),
                (100, 99, 100, h),
                (100, 100, 99, h),
                (100, 100, 100, H256::zero()),
                (0, 100, 100, h),
            ] {
                let before = sp_io::storage::root(sp_runtime::StateVersion::V1);
                assert!(adopt(hash, cap, snapshot, baseline, h, h, h).is_err());
                assert_eq!(sp_io::storage::root(sp_runtime::StateVersion::V1), before);
            }
            assert_ok!(adopt(h, u128::MAX, 100, u128::MAX, h, h, h));
            assert_eq!(
                adopted_policy().unwrap().lifetime_minted_baseline,
                u128::MAX
            );
            let before = AdoptedPolicy::get();
            assert!(adopt(h, u128::MAX, 100, 100, h, h, h).is_err());
            assert_eq!(AdoptedPolicy::get(), before);
        });
    }

    #[test]
    fn funded_transfers_continue_and_burn_cannot_restore_mint_headroom() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            activate(100);
            let transfer = RuntimeCall::Balances(pallet_balances::Call::transfer_allow_death {
                dest: AccountId32::new([2; 32]).into(),
                value: 20,
            });
            assert!(FixedSupplyFilter::contains(&transfer));
            assert_ok!(transfer.dispatch(RuntimeOrigin::signed(account())));
            assert_eq!(Balances::total_issuance(), 100);
            assert_ok!(Balances::burn(RuntimeOrigin::signed(account()), 10, true));
            assert_eq!(Balances::total_issuance(), 90);
            assert_eq!(post_adoption_burned(), Ok(Some(10)));
            assert!(!FixedSupplyFilter::contains(&sudo(force(80))));
            assert_eq!(adopted_policy().unwrap().lifetime_minted_baseline, 100);
            // The signed Sudo outer call is filtered before it may obtain Root
            // and invoke its inner call with dispatch_bypass_filter.
            let before = sp_io::storage::root(sp_runtime::StateVersion::V1);
            assert!(
                sudo(force(80))
                    .dispatch(RuntimeOrigin::signed(account()))
                    .is_err()
            );
            assert_eq!(sp_io::storage::root(sp_runtime::StateVersion::V1), before);
            assert_eq!(Balances::total_issuance(), 90);
        });
    }

    #[test]
    fn approved_snapshot_survives_fee_burns_but_never_an_issuance_increase() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            let h = H256::repeat_byte(1);
            assert_ok!(Balances::burn(RuntimeOrigin::signed(account()), 10, true));
            assert_ok!(adopt(h, 100, 100, 100, h, h, h));
            let policy = adopted_policy().unwrap();
            assert_eq!(policy.adopted_issuance, 90);
            assert_eq!(policy.approved_snapshot_ceiling, 100);
            assert_eq!(policy.lifetime_minted_baseline, 100);
            assert_eq!(post_adoption_burned(), Ok(Some(0)));
        });
        crate::new_test_ext().execute_with(|| {
            seed(101);
            let h = H256::repeat_byte(1);
            assert!(adopt(h, 200, 100, 200, h, h, h).is_err());
            assert!(!active());
        });
    }

    #[test]
    fn root_wrappers_raw_storage_and_every_code_upgrade_path_are_filtered() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            activate(200);
            let bad = vec![
                force(101),
                RuntimeCall::Balances(pallet_balances::Call::force_adjust_total_issuance {
                    direction: pallet_balances::AdjustmentDirection::Increase,
                    delta: 1,
                }),
                RuntimeCall::System(frame_system::Call::set_storage {
                    items: vec![(AdoptedPolicy::hashed_key().to_vec(), vec![])],
                }),
                RuntimeCall::System(frame_system::Call::kill_storage {
                    keys: vec![AdoptedPolicy::hashed_key().to_vec()],
                }),
                RuntimeCall::System(frame_system::Call::kill_prefix {
                    prefix: vec![],
                    subkeys: 1,
                }),
                RuntimeCall::System(frame_system::Call::set_code { code: vec![] }),
                RuntimeCall::System(frame_system::Call::set_code_without_checks { code: vec![] }),
                RuntimeCall::System(frame_system::Call::authorize_upgrade {
                    code_hash: H256::repeat_byte(5),
                }),
                RuntimeCall::System(frame_system::Call::authorize_upgrade_without_checks {
                    code_hash: H256::repeat_byte(5),
                }),
                RuntimeCall::System(frame_system::Call::apply_authorized_upgrade { code: vec![] }),
            ];
            for call in bad {
                assert!(!FixedSupplyFilter::contains(&call));
                let wrapped = RuntimeCall::Sudo(pallet_sudo::Call::sudo_unchecked_weight {
                    call: Box::new(call),
                    weight: frame_support::weights::Weight::zero(),
                });
                let nested = RuntimeCall::Sudo(pallet_sudo::Call::sudo_as {
                    who: account().into(),
                    call: Box::new(sudo(wrapped)),
                });
                assert!(!FixedSupplyFilter::contains(&nested));
                assert!(nested.dispatch(RuntimeOrigin::signed(account())).is_err());
            }
            assert!(FixedSupplyFilter::contains(&sudo(remark())));
            assert_ok!(sudo(remark()).dispatch(RuntimeOrigin::signed(account())));
        });
    }

    #[test]
    fn adopted_governance_blocks_sudo_impersonation_even_before_supply_adoption() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            crate::pallet_compute_governance::GovernanceAuthorityActive::<Runtime>::put(true);
            assert!(!active());
            let approve =
                RuntimeCall::ComputeGovernance(crate::pallet_compute_governance::Call::approve {
                    id: [7; 32],
                });
            let impersonation = RuntimeCall::Sudo(pallet_sudo::Call::sudo_as {
                who: account().into(),
                call: Box::new(approve),
            });
            assert!(!FixedSupplyFilter::contains(&impersonation));
            assert_eq!(
                impersonation
                    .dispatch(RuntimeOrigin::signed(account()))
                    .unwrap_err()
                    .error,
                frame_system::Error::<Runtime>::CallFiltered.into()
            );
            assert!(!FixedSupplyFilter::contains(&sudo(remark())));
            assert_eq!(Balances::total_issuance(), 100);
        });
    }

    #[test]
    fn preexisting_authorized_upgrade_cannot_bypass_governance_before_freeze() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            assert_ok!(System::authorize_upgrade(
                RuntimeOrigin::root(),
                H256::repeat_byte(7)
            ));
            crate::pallet_compute_governance::GovernanceAuthorityActive::<Runtime>::put(true);
            assert!(!active());
            let code = RuntimeCall::System(frame_system::Call::apply_authorized_upgrade {
                code: vec![1, 2, 3],
            });
            assert!(!FixedSupplyFilter::contains(&code));
            assert_eq!(
                code.clone()
                    .dispatch(RuntimeOrigin::signed(account()))
                    .unwrap_err()
                    .error,
                frame_system::Error::<Runtime>::CallFiltered.into()
            );
            assert_eq!(
                code.dispatch(RuntimeOrigin::none()).unwrap_err().error,
                frame_system::Error::<Runtime>::CallFiltered.into()
            );
        });
    }

    #[test]
    fn legacy_network_cannot_adopt_or_stamp_genesis_provenance_late() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            FreshGenesisVerified::kill();
            crate::pallet_compute_governance::GovernanceAuthorityActive::<Runtime>::put(true);
            let h = H256::repeat_byte(1);
            assert_eq!(
                adopt(h, 100, 100, 100, h, h, h),
                Err(DispatchError::Other("SupplyFreshGenesisAuditRequired"))
            );
            assert!(mark_fresh_genesis_verified().is_err());
            assert!(!FreshGenesisVerified::exists());
            assert!(!active());
        });
    }

    #[test]
    fn legacy_sudo_cannot_forge_or_clear_new_supply_namespace() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            FreshGenesisVerified::kill();
            assert!(!active());
            assert!(!crate::ComputeGovernance::governance_authority_active());
            let key = FreshGenesisVerified::hashed_key().to_vec();
            let writes = vec![
                RuntimeCall::System(frame_system::Call::set_storage {
                    items: vec![(
                        key.clone(),
                        GenesisProvenance {
                            version: 1,
                            issuance: 100,
                        }
                        .encode(),
                    )],
                }),
                RuntimeCall::System(frame_system::Call::kill_storage { keys: vec![key] }),
                RuntimeCall::System(frame_system::Call::kill_prefix {
                    prefix: AdoptionPrefix::pallet_prefix_hash().to_vec(),
                    subkeys: 100,
                }),
                RuntimeCall::System(frame_system::Call::kill_prefix {
                    prefix: vec![],
                    subkeys: 100,
                }),
            ];
            for call in writes {
                let nested = sudo(sudo(call));
                assert!(!FixedSupplyFilter::contains(&nested));
                assert_eq!(
                    nested
                        .dispatch(RuntimeOrigin::signed(account()))
                        .unwrap_err()
                        .error,
                    frame_system::Error::<Runtime>::CallFiltered.into()
                );
            }
            assert!(!FreshGenesisVerified::exists());
            assert!(FixedSupplyFilter::contains(&sudo(force(200))));
        });
    }

    #[test]
    fn corrupt_policy_and_excessive_nesting_fail_closed() {
        crate::new_test_ext().execute_with(|| {
            seed(100);
            activate(100);
            let mut nested = remark();
            for _ in 0..=MAX_SUDO_DEPTH {
                nested = sudo(nested);
            }
            assert!(!FixedSupplyFilter::contains(&nested));
            sp_io::storage::set(&AdoptedPolicy::hashed_key(), &[255]);
            assert!(active());
            assert!(adopted_policy().is_none());
            assert!(!FixedSupplyFilter::contains(&force(101)));
            assert!(post_adoption_burned().is_err());
            assert!(
                adopt(
                    H256::repeat_byte(1),
                    100,
                    100,
                    100,
                    H256::repeat_byte(2),
                    H256::repeat_byte(3),
                    H256::repeat_byte(4)
                )
                .is_err()
            );
        });
    }
}
