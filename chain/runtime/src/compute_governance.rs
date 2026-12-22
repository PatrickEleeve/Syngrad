//! Explicit, bounded governance adapters; no production policy is adopted here.
use crate::{
    AccountId, Balances, ComputeEconomics, ComputeGovernance, ComputeSettlement, Runtime,
    RuntimeOrigin, System, pallet_compute_economics, pallet_compute_governance,
    pallet_compute_settlement,
};
use alloc::vec::Vec;
use codec::DecodeAll;
use frame_support::{
    storage::StoragePrefixedMap,
    traits::{Contains, Get},
};
use pallet_compute_governance::{Action, GovernanceActions, Track};
use sp_core::H256;
use sp_runtime::{DispatchError, DispatchResult};

pub struct ComputeAdmissionGate;
pub struct RewardsActiveGate;
impl Get<bool> for RewardsActiveGate {
    fn get() -> bool {
        !ComputeGovernance::rewards_halted()
    }
}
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

/// Default remains disabled. The test cap is compiled only for runtime tests.
pub struct ComputeBudgetPolicy;
#[cfg(test)]
frame_support::parameter_types! {
    pub static TestComputeBudgetCap: u128 = 0;
    pub static TestComputeEta: sp_runtime::Permill = sp_runtime::Permill::zero();
}
pub fn delivery_eta() -> sp_runtime::Permill {
    #[cfg(test)]
    {
        TestComputeEta::get()
    }
    #[cfg(not(test))]
    {
        sp_runtime::Permill::zero()
    }
}
impl pallet_compute_economics::BudgetPolicy for ComputeBudgetPolicy {
    fn principal(_pool: u8) -> u128 {
        #[cfg(test)]
        {
            TestComputeBudgetCap::get()
        }
        #[cfg(not(test))]
        {
            0
        }
    }
    fn annual(pool: u8, _year: u32) -> u128 {
        Self::principal(pool)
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
    fn related_parties(action: &Action<AccountId>) -> Result<Vec<AccountId>, DispatchError> {
        let mut parties = Vec::new();
        if let Action::AttestCommercial { job, .. } = action {
            let job = H256::from(*job);
            let mut add = |who: AccountId| {
                if !parties.contains(&who) {
                    parties.push(who);
                }
            };
            let ledger = pallet_compute_settlement::Jobs::<Runtime>::get(job)
                .ok_or(DispatchError::Other("UnknownCommercialJob"))?;
            add(ledger.customer);
            // JobUnits is a chain-enforced BoundedVec<_, 64>, not a map scan.
            for id in pallet_compute_settlement::JobUnits::<Runtime>::get(job) {
                let unit = pallet_compute_settlement::Units::<Runtime>::get(job, id)
                    .ok_or(DispatchError::Other("UnknownCommercialUnit"))?;
                add(unit.terms.provider);
                add(unit.terms.beneficiary);
                add(unit.terms.verifier);
                add(unit.terms.arbitrator);
                if let Some(challenger) = unit.challenger {
                    add(challenger);
                }
            }
        }
        if let Action::SealDeliveryPeriod { jobs, .. } = action {
            for who in ComputeEconomics::seal_recused_accounts(jobs.as_slice())? {
                if !parties.contains(&who) {
                    parties.push(who);
                }
            }
        }
        Ok(parties)
    }
    fn review_weight(action: &Action<AccountId>) -> frame_support::weights::Weight {
        let database: frame_support::weights::RuntimeDbWeight =
            <Runtime as frame_system::Config>::DbWeight::get();
        if matches!(action, Action::ReconcileEconomicsCommitments { .. }) {
            return frame_support::weights::Weight::from_parts(3_000_000_000, 1_000_000)
                .saturating_add(database.reads_writes(200, 9));
        }
        // Each job eligibility read visits up to 64 bounded JobUnits (~40 KB).
        // Per-job weight accounts for the full bounded read while ensuring
        // action_execution_weight()'s 2x factor does not exceed normal block
        // limits for valid SealDeliveryPeriod batches (up to 64 jobs).
        match action {
            Action::AttestCommercial { .. } => {
                frame_support::weights::Weight::from_parts(200_000_000, 48_000)
                    .saturating_add(database.reads(70))
            }
            Action::SealDeliveryPeriod { jobs, .. } => {
                let count = jobs.len() as u64;
                frame_support::weights::Weight::from_parts(200_000_000, 20_000)
                    .saturating_mul(count)
                    .saturating_add(database.reads(70 * count))
            }
            _ => frame_support::weights::Weight::zero(),
        }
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
            Action::AttestCommercial {
                job,
                spec_hash,
                net_fee,
                evidence,
            } => {
                let job = H256::from(*job);
                let ledger = pallet_compute_settlement::Jobs::<Runtime>::get(job)
                    .ok_or(DispatchError::Other("UnknownCommercialJob"))?;
                if ledger.spec_hash != H256::from(*spec_hash)
                    || pallet_compute_settlement::PaidProtocolRevenue::<Runtime>::get(job)
                        != *net_fee
                {
                    return Err(DispatchError::Other("CommercialReviewBindingMismatch"));
                }
                ComputeSettlement::attest_commercial(root, job, H256::from(*evidence))
            }
            Action::AllocateTeam {
                beneficiary,
                amount,
                ..
            } => {
                if ComputeGovernance::new_work_paused() {
                    return Err(DispatchError::Other("ComputeNewGrantsPaused"));
                }
                ComputeEconomics::allocate_team(root, beneficiary.clone(), *amount)
            }
            Action::AttestSession {
                session,
                pool,
                recipients,
                evidence,
            } => {
                if ComputeGovernance::new_work_paused() {
                    return Err(DispatchError::Other("ComputeNewGrantsPaused"));
                }
                ComputeEconomics::attest_session(
                    root,
                    *session,
                    *pool,
                    *evidence,
                    recipients
                        .clone()
                        .into_inner()
                        .try_into()
                        .map_err(|_| DispatchError::Other("TooManySessionRecipients"))?,
                )
            }
            Action::SealDeliveryPeriod {
                period,
                jobs,
                budget,
                evidence,
            } => {
                if ComputeGovernance::new_work_paused() {
                    return Err(DispatchError::Other("ComputeNewGrantsPaused"));
                }
                ComputeEconomics::seal_delivery_period(
                    root,
                    *period,
                    jobs.clone()
                        .into_inner()
                        .try_into()
                        .map_err(|_| DispatchError::Other("TooManyDeliveryJobs"))?,
                    *budget,
                    *evidence,
                )
            }
            Action::ReconcileEconomicsCommitments { evidence } => {
                ComputeEconomics::reconcile_commitments(root, *evidence)
            }
            Action::EmergencyPause { .. }
            | Action::HaltRewards { .. }
            | Action::ResumeRewards { .. }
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
    #[test]
    fn governance_reward_halt_reaches_runtime_consumers_and_resumes() {
        use frame_support::traits::{Currency, ExistenceRequirement};
        ext(true).execute_with(|| {
            System::set_block_number(1);
            let _ = <Balances as Currency<AccountId>>::make_free_balance_be(&account(1), 100_000);
            pallet_compute_governance::SafetyMembers::<Runtime>::put(
                frame_support::BoundedVec::<
                    AccountId,
                    <Runtime as pallet_compute_governance::Config>::MaxMembers,
                >::try_from((11..=15).map(account).collect::<Vec<_>>())
                .unwrap(),
            );
            for track in [Track::Emergency, Track::Recovery] {
                pallet_compute_governance::AdoptedTrackPolicies::<Runtime>::insert(
                    track,
                    TrackPolicy {
                        threshold: if track == Track::Emergency { 2 } else { 3 },
                        delay: if track == Track::Emergency { 0 } else { 4 },
                        lifetime: 20,
                    },
                );
            }
            <Balances as Currency<AccountId>>::transfer(
                &account(1),
                &crate::Rewards::reward_pot_account(),
                100,
                ExistenceRequirement::KeepAlive,
            )
            .unwrap();
            crate::pallet_rewards::ClaimableRewards::<Runtime>::insert(account(1), 100);
            crate::pallet_rewards::TotalRewardLiability::<Runtime>::put(100);
            let params = crate::pallet_task_registry::CreateTaskParams {
                task_profile: Default::default(),
                epoch: 1,
                model_name: b"no-reward".to_vec().try_into().unwrap(),
                parameter_count: 1000,
                num_shards: 1,
                model_hash: [1; 32],
                min_train_steps: 50,
                crt_primes: vec![59].try_into().unwrap(),
                verification_profile: crate::pallet_task_registry::VerificationProfile::V2Sketch,
                sketch_config: Some(crate::pallet_task_registry::SketchConfig {
                    quantization_bits: 24,
                    max_l2_norm_quantized: 10 * (1u128 << 24),
                    sketch_dim: 128,
                    opened_coords_per_round: 128,
                    params_id: [7; 32],
                    min_worker_stake: 1000,
                }),
                expected_round_cost: 1,
                privacy_tier: crate::pallet_task_registry::PrivacyTier::SpotCheck,
            };
            assert_ok!(ComputeGovernance::propose(
                RuntimeOrigin::signed(account(11)),
                [81; 32],
                Action::HaltRewards { incident: [1; 32] },
                [2; 32],
                Default::default()
            ));
            for n in [12, 13] {
                assert_ok!(ComputeGovernance::approve(
                    RuntimeOrigin::signed(account(n)),
                    [81; 32]
                ));
            }
            assert_ok!(ComputeGovernance::execute(
                RuntimeOrigin::signed(account(99)),
                [81; 32]
            ));
            assert!(ComputeGovernance::rewards_halted());
            assert_noop!(
                crate::Rewards::claim_rewards(RuntimeOrigin::signed(account(1)), 100),
                crate::pallet_rewards::Error::<Runtime>::RewardsHalted
            );
            assert_noop!(
                crate::Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(account(1)), 1, 1),
                crate::pallet_rewards::Error::<Runtime>::RewardsHalted
            );
            assert_noop!(
                crate::TaskRegistry::create_task(
                    RuntimeOrigin::signed(account(1)),
                    params.clone(),
                    10_000
                ),
                crate::pallet_task_registry::Error::<Runtime>::RewardBearingTasksHalted
            );
            assert_ok!(crate::TaskRegistry::create_task(
                RuntimeOrigin::signed(account(1)),
                params.clone(),
                0
            ));
            assert_ok!(ComputeGovernance::propose(
                RuntimeOrigin::signed(account(1)),
                [82; 32],
                Action::ResumeRewards { evidence: [3; 32] },
                [4; 32],
                Default::default()
            ));
            for n in [2, 3, 4] {
                assert_ok!(ComputeGovernance::approve(
                    RuntimeOrigin::signed(account(n)),
                    [82; 32]
                ));
            }
            System::set_block_number(5);
            assert_ok!(ComputeGovernance::execute(
                RuntimeOrigin::signed(account(99)),
                [82; 32]
            ));
            assert!(!ComputeGovernance::rewards_halted());
            assert_ok!(crate::Rewards::claim_rewards(
                RuntimeOrigin::signed(account(1)),
                100
            ));
            assert_ok!(crate::Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::signed(account(1)),
                1,
                1
            ));
            assert_noop!(
                crate::TaskRegistry::create_task(
                    RuntimeOrigin::signed(account(1)),
                    params.clone(),
                    0
                ),
                crate::pallet_task_registry::Error::<Runtime>::InsufficientRewardBudget
            );
            assert_ok!(crate::TaskRegistry::create_task(
                RuntimeOrigin::signed(account(1)),
                params,
                10_000
            ));
        });
    }
    fn ext(active: bool) -> sp_io::TestExternalities {
        TestComputeBudgetCap::set(0);
        TestComputeEta::set(sp_runtime::Permill::zero());
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(account(1), 1000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        pallet_compute_economics::GenesisConfig::<Runtime>::default()
            .assimilate_storage(&mut storage)
            .unwrap();
        if active {
            pallet_compute_governance::GenesisConfig::<Runtime> {
                rewards_halted: false,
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
                        Track::Treasury,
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
            assert_eq!(
                <ComputeBudgetPolicy as pallet_compute_economics::BudgetPolicy>::principal(0),
                0
            );
            assert_eq!(delivery_eta(), sp_runtime::Permill::zero());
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
    fn enact_business(id: u8, action: Action<AccountId>) {
        use sp_runtime::traits::Dispatchable;
        let start = System::block_number();
        assert_ok!(ComputeGovernance::propose(
            RuntimeOrigin::signed(account(1)),
            [id; 32],
            action,
            [9; 32],
            vec![].try_into().unwrap()
        ));
        for voter in [2, 3] {
            assert_ok!(ComputeGovernance::approve(
                RuntimeOrigin::signed(account(voter)),
                [id; 32]
            ));
        }
        assert_noop!(
            ComputeGovernance::execute(RuntimeOrigin::signed(account(4)), [id; 32]),
            pallet_compute_governance::Error::<Runtime>::TooEarly
        );
        System::set_block_number(start + 2);
        assert_ok!(
            crate::RuntimeCall::ComputeGovernance(pallet_compute_governance::Call::execute {
                id: [id; 32]
            })
            .dispatch(RuntimeOrigin::signed(account(4)))
        );
        assert!(matches!(
            pallet_compute_governance::Proposals::<Runtime>::get([id; 32])
                .unwrap()
                .status,
            pallet_compute_governance::Status::Executed
        ));
    }

    #[test]
    fn signed_delayed_business_actions_work_with_sudo_still_filtered() {
        use frame_support::traits::Currency;
        use sp_runtime::traits::Dispatchable;
        ext(true).execute_with(|| {
            System::set_block_number(1);
            TestComputeBudgetCap::set(10_000);
            let ed = Balances::minimum_balance();
            for pool in [
                pallet_compute_economics::TEAM,
                pallet_compute_economics::CONSENSUS,
            ] {
                let _ =
                    Balances::make_free_balance_be(&ComputeEconomics::account(pool), ed + 10_000);
            }
            let beneficiary = account(9);
            assert_noop!(
                ComputeEconomics::allocate_team(
                    RuntimeOrigin::signed(account(1)),
                    beneficiary.clone(),
                    100
                ),
                sp_runtime::DispatchError::BadOrigin
            );
            let call = crate::RuntimeCall::Sudo(pallet_sudo::Call::sudo {
                call: alloc::boxed::Box::new(crate::RuntimeCall::ComputeEconomics(
                    pallet_compute_economics::Call::allocate_team {
                        beneficiary: beneficiary.clone(),
                        amount: 100,
                    },
                )),
            });
            assert_eq!(
                call.dispatch(RuntimeOrigin::signed(account(1)))
                    .unwrap_err()
                    .error,
                frame_system::Error::<Runtime>::CallFiltered.into()
            );
            enact_business(
                31,
                Action::AllocateTeam {
                    beneficiary: beneficiary.clone(),
                    amount: 100,
                    evidence: [3; 32],
                },
            );
            assert_eq!(
                pallet_compute_economics::TeamAllocations::<Runtime>::get(&beneficiary),
                Some(100)
            );
            ComputeEconomics::record_session_snapshot_or_failure(7, vec![beneficiary.clone()]);
            enact_business(
                32,
                Action::Budget {
                    pool: pallet_compute_economics::CONSENSUS,
                    year: 0,
                    amount: 1000,
                },
            );
            enact_business(
                33,
                Action::AttestSession {
                    session: 7,
                    pool: pallet_compute_economics::CONSENSUS,
                    recipients: vec![(beneficiary.clone(), 200)].try_into().unwrap(),
                    evidence: [4; 32],
                },
            );
            let award = pallet_compute_economics::SessionAwards::<Runtime>::get(7).unwrap();
            assert_eq!(award.3, [4; 32]);
            assert_eq!(award.4.into_inner(), vec![(beneficiary, 200)]);
            assert!(ComputeGovernance::governance_authority_active());
            TestComputeBudgetCap::set(0);
        });
    }

    fn completed_commercial_job(job: H256, customer: AccountId) {
        use pallet_compute_settlement::{
            Contract, Ledger, Maturity, Outcome, ServiceKind, State, Unit,
        };
        pallet_compute_settlement::Jobs::<Runtime>::insert(
            job,
            Ledger {
                customer,
                spec_hash: H256::repeat_byte(8),
                cancelled: false,
                protocol_funded: false,
                test_job: false,
                deposited: 100,
                available: 0,
                locked: 0,
                pending: 0,
                claimable: 0,
                withdrawn: 0,
                refunded: 0,
            },
        );
        let id = H256::repeat_byte(7);
        pallet_compute_settlement::JobUnits::<Runtime>::insert(
            job,
            frame_support::BoundedVec::<_, frame_support::traits::ConstU32<64>>::try_from(vec![id])
                .unwrap(),
        );
        pallet_compute_settlement::Units::<Runtime>::insert(
            job,
            id,
            Unit {
                terms: Contract {
                    service: ServiceKind::Compute,
                    maturity: Maturity::IndependentEvidence,
                    provider: account(10),
                    signing_key: [10; 32],
                    beneficiary: account(10),
                    verifier: account(11),
                    arbitrator: account(12),
                    quote_hash: H256::repeat_byte(6),
                    image_digest: H256::repeat_byte(5),
                    input_manifest_hash: H256::repeat_byte(4),
                    parent_unit: None,
                    audit_scope: H256::zero(),
                    parent_receipt: H256::zero(),
                    required_audits: 0,
                    generation: 1,
                    price: 90,
                    liability: 1,
                    submit_by: 10,
                    verify_by: 20,
                    challenge_period: 2,
                    arbitrate_by: 30,
                    challenge_deposit: 1,
                },
                state: State::Paid,
                receipt_hash: H256::repeat_byte(3),
                outcome: Outcome::Pass,
                challenge_until: 22,
                challenger: None,
                verification_evidence: H256::repeat_byte(2),
                challenge_evidence: H256::zero(),
                challenge_reason: 0,
                arbitration_evidence: H256::zero(),
                verifier_liability: 1,
                arbitrator_liability: 1,
            },
        );
        pallet_compute_settlement::PaidProtocolRevenue::<Runtime>::insert(job, 10);
    }

    #[test]
    fn signed_commercial_review_binds_fee_spec_and_recuses_known_parties() {
        ext(true).execute_with(|| {
            System::set_block_number(1);
            let job = H256::repeat_byte(1);
            completed_commercial_job(job, account(5));
            let action = Action::AttestCommercial {
                job: job.0,
                spec_hash: [8; 32],
                net_fee: 10,
                evidence: [9; 32],
            };
            assert_noop!(
                ComputeGovernance::propose(
                    RuntimeOrigin::signed(account(5)),
                    [40; 32],
                    action.clone(),
                    [9; 32],
                    vec![].try_into().unwrap()
                ),
                pallet_compute_governance::Error::<Runtime>::ConflictOfInterest
            );
            assert_noop!(
                ComputeSettlement::attest_commercial(
                    RuntimeOrigin::signed(account(1)),
                    job,
                    H256::repeat_byte(9)
                ),
                sp_runtime::DispatchError::BadOrigin
            );
            enact_business(41, action);
            assert_eq!(
                pallet_compute_settlement::CommercialApproval::<Runtime>::get(job),
                Some(H256::repeat_byte(9))
            );
            assert_eq!(ComputeSettlement::eligible_net_fee(job), Some(10));
        });
    }
    #[test]
    fn commercial_review_rechecks_binding_and_new_conflicts_at_execution() {
        for case in 0..3 {
            ext(true).execute_with(|| {
                System::set_block_number(1);
                let job = H256::repeat_byte(1);
                completed_commercial_job(job, account(9));
                assert_ok!(ComputeGovernance::propose(
                    RuntimeOrigin::signed(account(1)),
                    [44; 32],
                    Action::AttestCommercial {
                        job: job.0,
                        spec_hash: [8; 32],
                        net_fee: 10,
                        evidence: [9; 32]
                    },
                    [9; 32],
                    vec![].try_into().unwrap()
                ));
                for voter in [2, 3] {
                    assert_ok!(ComputeGovernance::approve(
                        RuntimeOrigin::signed(account(voter)),
                        [44; 32]
                    ));
                }
                match case {
                    0 => pallet_compute_settlement::PaidProtocolRevenue::<Runtime>::insert(job, 11),
                    1 => pallet_compute_settlement::Jobs::<Runtime>::mutate(job, |ledger| {
                        ledger.as_mut().unwrap().spec_hash = H256::repeat_byte(6)
                    }),
                    _ => pallet_compute_settlement::Jobs::<Runtime>::mutate(job, |ledger| {
                        ledger.as_mut().unwrap().customer = account(2)
                    }),
                }
                System::set_block_number(3);
                assert!(
                    ComputeGovernance::execute(RuntimeOrigin::signed(account(4)), [44; 32])
                        .is_err()
                );
                assert!(
                    !pallet_compute_settlement::CommercialApproval::<Runtime>::contains_key(job)
                );
                assert!(matches!(
                    pallet_compute_governance::Proposals::<Runtime>::get([44; 32])
                        .unwrap()
                        .status,
                    pallet_compute_governance::Status::Approved
                ));
            });
        }
    }

    #[test]
    fn signed_delivery_seal_and_legacy_reconcile_use_typed_delayed_actions() {
        use frame_support::traits::Currency;
        ext(true).execute_with(|| {
            TestComputeBudgetCap::set(10_000);
            TestComputeEta::set(sp_runtime::Permill::one());
            System::set_block_number(1);
            let ed = Balances::minimum_balance();
            let _ = Balances::make_free_balance_be(
                &ComputeEconomics::account(pallet_compute_economics::DELIVERY),
                ed + 1000,
            );
            let _ = Balances::make_free_balance_be(&account(10), ed);
            enact_business(
                50,
                Action::Budget {
                    pool: pallet_compute_economics::DELIVERY,
                    year: 0,
                    amount: 1000,
                },
            );
            let job = H256::repeat_byte(1);
            // Explicit terminal ledger fixture; the proposal/approval/execute
            // sequence below uses actual runtime signed dispatch.
            completed_commercial_job(job, account(9));
            enact_business(
                51,
                Action::AttestCommercial {
                    job: job.0,
                    spec_hash: [8; 32],
                    net_fee: 10,
                    evidence: [9; 32],
                },
            );
            let year_blocks: u64 =
                <Runtime as pallet_compute_economics::Config>::BlocksPerYear::get();
            System::set_block_number(year_blocks + 1);
            enact_business(
                52,
                Action::SealDeliveryPeriod {
                    period: 0,
                    jobs: vec![job.0].try_into().unwrap(),
                    budget: 9,
                    evidence: [6; 32],
                },
            );
            let allocation =
                pallet_compute_economics::DeliveryAllocations::<Runtime>::get(job.0).unwrap();
            assert_eq!(allocation.0, 0);
            assert_eq!(allocation.1.into_inner(), vec![(account(10), 9)]);
            assert_ok!(ComputeEconomics::settle_delivery(
                RuntimeOrigin::signed(account(8)),
                vec![job.0].try_into().unwrap()
            ));
            assert_eq!(Balances::free_balance(account(10)), ed + 9);
            assert!(pallet_compute_economics::DeliveryPaid::<Runtime>::get(
                job.0
            ));
            // Removing only the version models an old unpublished state whose
            // persisted per-year commitments need bounded reconciliation.
            pallet_compute_economics::CommitmentLedgerVersion::<Runtime>::kill();
            enact_business(
                53,
                Action::ReconcileEconomicsCommitments { evidence: [5; 32] },
            );
            assert_eq!(
                pallet_compute_economics::CommitmentLedgerVersion::<Runtime>::get(),
                Some(1)
            );
            TestComputeBudgetCap::set(0);
            TestComputeEta::set(sp_runtime::Permill::zero());
        });
    }

    #[test]
    fn commercial_review_recuses_unit_challenger() {
        ext(true).execute_with(|| {
            System::set_block_number(1);
            let job = H256::repeat_byte(2);
            completed_commercial_job(job, account(9));
            pallet_compute_settlement::Units::<Runtime>::mutate(
                job,
                H256::repeat_byte(7),
                |unit| {
                    unit.as_mut().unwrap().challenger = Some(account(5));
                },
            );
            let action = Action::AttestCommercial {
                job: job.0,
                spec_hash: [8; 32],
                net_fee: 10,
                evidence: [9; 32],
            };
            let parties = ComputeGovernanceExecutor::related_parties(&action).unwrap();
            assert!(parties.contains(&account(5)));
            assert_noop!(
                ComputeGovernance::propose(
                    RuntimeOrigin::signed(account(5)),
                    [54; 32],
                    action.clone(),
                    [9; 32],
                    vec![].try_into().unwrap()
                ),
                pallet_compute_governance::Error::<Runtime>::ConflictOfInterest
            );
            assert_ok!(ComputeGovernance::propose(
                RuntimeOrigin::signed(account(1)),
                [54; 32],
                action,
                [9; 32],
                vec![].try_into().unwrap()
            ));
            assert_noop!(
                ComputeGovernance::approve(RuntimeOrigin::signed(account(5)), [54; 32]),
                pallet_compute_governance::Error::<Runtime>::ConflictOfInterest
            );
            for voter in [2, 3] {
                assert_ok!(ComputeGovernance::approve(
                    RuntimeOrigin::signed(account(voter)),
                    [54; 32]
                ));
            }
            System::set_block_number(3);
            assert_noop!(
                ComputeGovernance::execute(RuntimeOrigin::signed(account(5)), [54; 32]),
                pallet_compute_governance::Error::<Runtime>::ConflictOfInterest
            );
            assert_ok!(ComputeGovernance::execute(
                RuntimeOrigin::signed(account(4)),
                [54; 32]
            ));
        });
    }

    #[test]
    fn seal_delivery_period_max_batch_fits_within_normal_block_weight() {
        let jobs: Vec<[u8; 32]> = (1u8..=64).map(|i| [i; 32]).collect();
        let action = Action::SealDeliveryPeriod {
            period: 0,
            jobs: jobs.try_into().unwrap(),
            budget: 100,
            evidence: [6; 32],
        };
        let limits: frame_system::limits::BlockWeights =
            <Runtime as frame_system::Config>::BlockWeights::get();
        let normal = limits.get(frame_support::dispatch::DispatchClass::Normal);
        let maximum = normal
            .max_extrinsic
            .or(normal.max_total)
            .unwrap_or(limits.max_block);
        let weight = ComputeGovernance::action_execution_weight(&action);
        assert!(weight.ref_time() > 0 && weight.proof_size() > 0);
        assert!(weight.all_lte(maximum));
    }
}
