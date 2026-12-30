//! Funded, native-asset budgets. This pallet never issues currency. Production
//! adoption, issuance enforcement and identity/fee eligibility remain runtime policy.
#![cfg_attr(not(feature = "std"), no_std)]
use codec::{Decode, DecodeAll, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{
    PalletId,
    pallet_prelude::*,
    traits::{Currency, ExistenceRequirement},
};
use frame_system::pallet_prelude::*;
pub use pallet::*;
use scale_info::TypeInfo;
use sp_runtime::{
    Permill,
    traits::{AccountIdConversion, SaturatedConversion},
};
use sp_std::vec::Vec;

pub const DELIVERY: u8 = 0;
pub const TREASURY: u8 = 1;
pub const TEAM: u8 = 2;
pub const CONSENSUS: u8 = 3;
pub const RESEARCH: u8 = 4;
pub const ONBOARDING: u8 = 5;
pub const VALIDATOR_FEES: u8 = 6;
pub const PROTOCOL_REVENUE: u8 = 7;
/// No production schedule is implicitly adopted. Zero caps disable disbursement.
pub trait BudgetPolicy {
    fn principal(pool: u8) -> u128;
    fn annual(pool: u8, year: u32) -> u128;
}
impl BudgetPolicy for () {
    fn principal(_: u8) -> u128 {
        0
    }
    fn annual(_: u8, _: u32) -> u128 {
        0
    }
}
/// Read-only settled commercial evidence. Return None unless irreversible net
/// protocol fees, external commercial eligibility, and all dispute/refund closure
/// are established. Protocol-funded/test jobs MUST return None.
pub type RewardEvidence<AccountId> = (u128, Permill, Vec<(AccountId, u128)>);
pub type DeliveryBatchItem<AccountId> = ([u8; 32], u128, Permill, Vec<(AccountId, u128)>);
pub trait DeliveryEligibility<AccountId> {
    fn finalized_reward(job: [u8; 32]) -> Option<RewardEvidence<AccountId>>;
}
impl<AccountId> DeliveryEligibility<AccountId> for () {
    fn finalized_reward(_: [u8; 32]) -> Option<RewardEvidence<AccountId>> {
        None
    }
}
/// Runtime reader must return the recorded authority set only for a completed
/// session, never caller-supplied membership or a merely scheduled future set.
pub trait CompletedSessions<AccountId> {
    fn authorities(session: u32) -> Option<Vec<AccountId>>;
}
impl<AccountId> CompletedSessions<AccountId> for () {
    fn authorities(_: u32) -> Option<Vec<AccountId>> {
        None
    }
}
/// Integer vesting: no catch-up at month 12; fully vested at month 48.
pub fn vested(principal: u128, month: u32) -> u128 {
    {
        let elapsed = u128::from(month.saturating_sub(12).min(36));
        (principal / 36) * elapsed + (principal % 36) * elapsed / 36
    }
}
#[derive(
    Encode, Decode, DecodeWithMemTracking, Clone, PartialEq, Eq, TypeInfo, MaxEncodedLen, Debug,
)]
pub struct Grant<AccountId> {
    pub pool: u8,
    pub year: u32,
    pub project: [u8; 32],
    pub beneficiary: AccountId,
    pub amount: u128,
    pub execute_at: u64,
    pub milestone: [u8; 32],
}
#[derive(Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen)]
#[scale_info(skip_type_params(MaxJobs))]
pub struct DeliveryPeriod<MaxJobs: Get<u32>> {
    pub jobs: BoundedVec<[u8; 32], MaxJobs>,
    pub evidence: [u8; 32],
    pub approved_budget: u128,
    pub eligible_total: u128,
    pub allocated_total: u128,
}
#[frame_support::pallet]
pub mod pallet {
    use super::*;
    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type RewardsActive: Get<bool>;
        type Currency: Currency<Self::AccountId, Balance = u128>;
        type GovernanceOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        type SessionServiceOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        type SafetyOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        type CompletedSessions: CompletedSessions<Self::AccountId>;
        #[pallet::constant]
        type MaxPauseBlocks: Get<u64>;
        type Policy: BudgetPolicy;
        type SettlementEligibility: DeliveryEligibility<Self::AccountId>;
        #[pallet::constant]
        type PalletId: Get<PalletId>;
        #[pallet::constant]
        type BlocksPerYear: Get<u64>;
        #[pallet::constant]
        type GrantDelay: Get<u64>;
        #[pallet::constant]
        type MaxRecipients: Get<u32>;
        #[pallet::constant]
        type Eta: Get<Permill>;
    }
    #[pallet::pallet]
    pub struct Pallet<T>(_);
    #[pallet::storage]
    pub type CommitmentLedgerVersion<T> = StorageValue<_, u8>;
    #[pallet::storage]
    pub type TotalCommitted<T> = StorageMap<_, Twox64Concat, u8, u128, ValueQuery>;
    #[pallet::storage]
    pub type DeliveryPeriods<T: Config> =
        StorageMap<_, Twox64Concat, u32, DeliveryPeriod<T::MaxRecipients>>;
    #[pallet::storage]
    pub type DeliveryAllocations<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        [u8; 32],
        (u32, BoundedVec<(T::AccountId, u128), T::MaxRecipients>),
    >;
    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        #[serde(skip)]
        pub _marker: core::marker::PhantomData<T>,
    }
    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                _marker: core::marker::PhantomData,
            }
        }
    }
    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            CommitmentLedgerVersion::<T>::put(1);
        }
    }
    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Funded {
            pool: u8,
            amount: u128,
        },
        BudgetApproved {
            pool: u8,
            year: u32,
            amount: u128,
        },
        GrantApproved {
            id: [u8; 32],
            amount: u128,
        },
        GrantPaid {
            id: [u8; 32],
        },
        DeliveryRewarded {
            job: [u8; 32],
        },
        SessionRewarded {
            session: u32,
        },
        NewGrantsPaused {
            until: u64,
            evidence: [u8; 32],
        },
        NewGrantsResumed,
        SessionSnapshotFailed {
            session: u32,
            code: u8,
        },
        SessionRecorded {
            session: u32,
        },
        SessionAttested {
            session: u32,
            evidence: [u8; 32],
        },
        TeamAllocation {
            beneficiary: T::AccountId,
            amount: u128,
        },
        TeamClaimed {
            beneficiary: T::AccountId,
            amount: u128,
        },
        CommitmentsReconciled {
            evidence: [u8; 32],
        },
        DeliveryPeriodSealed {
            period: u32,
            budget: u128,
            allocated: u128,
            evidence: [u8; 32],
        },
    }
    /// Permanent fail-closed diagnostic: 1 duplicate/conflict, 2 empty,
    /// 3 exceeds recipient bound, 4 duplicate authority, 5 other rejection.
    #[pallet::storage]
    pub type SessionSnapshotFailures<T> = StorageMap<_, Twox64Concat, u32, u8>;
    #[pallet::storage]
    pub type CompletedSessionAuthorities<T: Config> =
        StorageMap<_, Twox64Concat, u32, BoundedVec<T::AccountId, T::MaxRecipients>>;
    #[pallet::storage]
    pub type PauseUntil<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type SessionAwards<T: Config> = StorageMap<
        _,
        Twox64Concat,
        u32,
        (
            u8,
            u32,
            u64,
            [u8; 32],
            BoundedVec<(T::AccountId, u128), T::MaxRecipients>,
        ),
    >;
    #[pallet::storage]
    pub type TeamAllocations<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u128>;
    #[pallet::storage]
    pub type TeamAllocated<T> = StorageValue<_, u128, ValueQuery>;
    #[pallet::storage]
    pub type TeamClaimed<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;
    #[pallet::storage]
    pub type Paid<T> = StorageMap<_, Twox64Concat, u8, u128, ValueQuery>;
    #[pallet::storage]
    pub type AnnualPaid<T> =
        StorageDoubleMap<_, Twox64Concat, u8, Twox64Concat, u32, u128, ValueQuery>;
    /// Set exactly once. Unused annual capacity never rolls forward.
    #[pallet::storage]
    pub type Budgets<T> = StorageDoubleMap<_, Twox64Concat, u8, Twox64Concat, u32, u128>;
    #[pallet::storage]
    pub type ProjectApproved<T> =
        StorageMap<_, Blake2_128Concat, (u8, u32, [u8; 32]), u128, ValueQuery>;
    #[pallet::storage]
    pub type Committed<T> =
        StorageDoubleMap<_, Twox64Concat, u8, Twox64Concat, u32, u128, ValueQuery>;
    #[pallet::storage]
    pub type Grants<T: Config> = StorageMap<_, Blake2_128Concat, [u8; 32], Grant<T::AccountId>>;
    #[pallet::storage]
    pub type Executed<T> = StorageMap<_, Blake2_128Concat, [u8; 32], bool, ValueQuery>;
    #[pallet::storage]
    pub type DeliveryPaid<T> = StorageMap<_, Blake2_128Concat, [u8; 32], bool, ValueQuery>;
    #[pallet::storage]
    pub type SessionPaid<T> = StorageMap<_, Twox64Concat, u32, bool, ValueQuery>;
    #[pallet::error]
    pub enum Error<T> {
        InvalidPool,
        Duplicate,
        Overflow,
        BudgetExceeded,
        NotReady,
        WrongYear,
        InvalidRecipients,
        Missing,
        InvalidPolicy,
        NotEligible,
        Paused,
        InvalidEvidence,
        CommitmentMigrationRequired,
        UnsealedDelivery,
        PeriodNotClosed,
        ZeroAllocation,
        TooManyLegacyEntries,
        RewardsHalted,
    }
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Deposits transfer existing CMP; donations never reset a pool's caps.
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(30_000_000, 4_000))]
        pub fn fund(origin: OriginFor<T>, pool: u8, amount: u128) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(pool <= PROTOCOL_REVENUE, Error::<T>::InvalidPool);
            ensure!(amount > 0, Error::<T>::ZeroAllocation);
            T::Currency::transfer(
                &who,
                &Self::account(pool),
                amount,
                ExistenceRequirement::KeepAlive,
            )?;
            Self::deposit_event(Event::Funded { pool, amount });
            Ok(())
        }
        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(15_000_000, 4_000))]
        pub fn approve_budget(
            origin: OriginFor<T>,
            pool: u8,
            year: u32,
            amount: u128,
        ) -> DispatchResult {
            T::GovernanceOrigin::ensure_origin(origin)?;
            Self::require_commitment_ledger()?;
            ensure!(pool <= PROTOCOL_REVENUE, Error::<T>::InvalidPool);
            ensure!(
                !Budgets::<T>::contains_key(pool, year),
                Error::<T>::Duplicate
            );
            ensure!(
                amount <= T::Policy::annual(pool, year),
                Error::<T>::BudgetExceeded
            );
            Budgets::<T>::insert(pool, year, amount);
            Self::deposit_event(Event::BudgetApproved { pool, year, amount });
            Ok(())
        }
        /// Governance attests milestone acceptance and related-project identity.
        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(20_000_000, 5_000))]
        pub fn approve_grant(
            origin: OriginFor<T>,
            id: [u8; 32],
            pool: u8,
            project: [u8; 32],
            beneficiary: T::AccountId,
            amount: u128,
            milestone: [u8; 32],
        ) -> DispatchResult {
            T::GovernanceOrigin::ensure_origin(origin)?;
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            Self::require_commitment_ledger()?;
            ensure!(Self::now() >= PauseUntil::<T>::get(), Error::<T>::Paused);
            ensure!(amount > 0, Error::<T>::ZeroAllocation);
            ensure!(milestone != [0; 32], Error::<T>::InvalidEvidence);
            ensure!(
                matches!(pool, TREASURY | RESEARCH | ONBOARDING | PROTOCOL_REVENUE),
                Error::<T>::InvalidPool
            );
            ensure!(!Grants::<T>::contains_key(id), Error::<T>::Duplicate);
            let year = Self::year()?;
            let aggregate = ProjectApproved::<T>::get((pool, year, project))
                .checked_add(amount)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                aggregate <= T::Policy::annual(pool, year) / 10,
                Error::<T>::BudgetExceeded
            );
            let committed = Committed::<T>::get(pool, year)
                .checked_add(amount)
                .ok_or(Error::<T>::Overflow)?;
            let used = AnnualPaid::<T>::get(pool, year)
                .checked_add(committed)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                used <= Budgets::<T>::get(pool, year).ok_or(Error::<T>::Missing)?,
                Error::<T>::BudgetExceeded
            );
            let total_committed = Self::check_new_commitment(pool, amount)?;
            let execute_at = Self::now()
                .checked_add(T::GrantDelay::get())
                .ok_or(Error::<T>::Overflow)?;
            Grants::<T>::insert(
                id,
                Grant {
                    pool,
                    year,
                    project,
                    beneficiary,
                    amount,
                    execute_at,
                    milestone,
                },
            );
            ProjectApproved::<T>::insert((pool, year, project), aggregate);
            Committed::<T>::insert(pool, year, committed);
            TotalCommitted::<T>::insert(pool, total_committed);
            Self::deposit_event(Event::GrantApproved { id, amount });
            Ok(())
        }
        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(40_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn execute_grant(origin: OriginFor<T>, id: [u8; 32]) -> DispatchResult {
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            ensure_signed(origin)?;
            let g = Grants::<T>::get(id).ok_or(Error::<T>::Missing)?;
            ensure!(!Executed::<T>::get(id), Error::<T>::Duplicate);
            ensure!(Self::now() >= g.execute_at, Error::<T>::NotReady);
            Self::release_commitment(g.pool, g.year, g.amount)?;
            Self::spend_for_year(g.pool, g.year, &[(g.beneficiary, g.amount)])?;
            Executed::<T>::insert(id, true);
            Self::deposit_event(Event::GrantPaid { id });
            Ok(())
        }
        #[pallet::call_index(7)]
        #[pallet::weight(Weight::from_parts(20_000_000, 4_000))]
        pub fn pause_new_grants(origin: OriginFor<T>, evidence: [u8; 32]) -> DispatchResult {
            T::SafetyOrigin::ensure_origin(origin)?;
            ensure!(evidence != [0; 32], Error::<T>::InvalidEvidence);
            ensure!(Self::now() >= PauseUntil::<T>::get(), Error::<T>::Paused);
            ensure!(T::MaxPauseBlocks::get() > 0, Error::<T>::InvalidPolicy);
            let until = Self::now()
                .checked_add(T::MaxPauseBlocks::get())
                .ok_or(Error::<T>::Overflow)?;
            PauseUntil::<T>::put(until);
            Self::deposit_event(Event::NewGrantsPaused { until, evidence });
            Ok(())
        }
        #[pallet::call_index(8)]
        #[pallet::weight(Weight::from_parts(10_000_000, 2_000))]
        pub fn resume_new_grants(origin: OriginFor<T>) -> DispatchResult {
            T::SafetyOrigin::ensure_origin(origin)?;
            PauseUntil::<T>::kill();
            Self::deposit_event(Event::NewGrantsResumed);
            Ok(())
        }
        /// Privileged service attestation binds evidence and bounded amounts to
        /// runtime-recorded, completed-session authorities. No self-report path.
        #[pallet::call_index(9)]
        #[pallet::weight(
            Weight::from_parts(30_000_000, 8_000).saturating_add(
                Weight::from_parts(30_000_000, 8_000).saturating_mul(recipients.len() as u64)
            )
        )]
        pub fn attest_session(
            origin: OriginFor<T>,
            session: u32,
            pool: u8,
            evidence: [u8; 32],
            recipients: BoundedVec<(T::AccountId, u128), T::MaxRecipients>,
        ) -> DispatchResult {
            T::SessionServiceOrigin::ensure_origin(origin)?;
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            Self::require_commitment_ledger()?;
            ensure!(Self::now() >= PauseUntil::<T>::get(), Error::<T>::Paused);
            ensure!(
                pool == CONSENSUS || pool == VALIDATOR_FEES,
                Error::<T>::InvalidPool
            );
            ensure!(evidence != [0; 32], Error::<T>::InvalidEvidence);
            ensure!(
                !SessionAwards::<T>::contains_key(session) && !SessionPaid::<T>::get(session),
                Error::<T>::Duplicate
            );
            ensure!(
                !SessionSnapshotFailures::<T>::contains_key(session),
                Error::<T>::NotEligible
            );
            let authorities =
                T::CompletedSessions::authorities(session).ok_or(Error::<T>::NotReady)?;
            ensure!(!recipients.is_empty(), Error::<T>::InvalidRecipients);
            let mut seen = Vec::new();
            let mut total = 0u128;
            for (who, amount) in &recipients {
                ensure!(*amount > 0, Error::<T>::ZeroAllocation);
                ensure!(
                    authorities.contains(who) && !seen.contains(who),
                    Error::<T>::InvalidRecipients
                );
                seen.push(who.clone());
                total = total.checked_add(*amount).ok_or(Error::<T>::Overflow)?;
            }
            let year = Self::year()?;
            let committed = Committed::<T>::get(pool, year)
                .checked_add(total)
                .ok_or(Error::<T>::Overflow)?;
            let used = AnnualPaid::<T>::get(pool, year)
                .checked_add(committed)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                used <= Budgets::<T>::get(pool, year).ok_or(Error::<T>::Missing)?
                    && used <= T::Policy::annual(pool, year),
                Error::<T>::BudgetExceeded
            );
            let total_committed = Self::check_new_commitment(pool, total)?;
            let at = Self::now()
                .checked_add(T::GrantDelay::get())
                .ok_or(Error::<T>::Overflow)?;
            Committed::<T>::insert(pool, year, committed);
            TotalCommitted::<T>::insert(pool, total_committed);
            SessionAwards::<T>::insert(session, (pool, year, at, evidence, recipients));
            Self::deposit_event(Event::SessionAttested { session, evidence });
            Ok(())
        }
        #[pallet::call_index(10)]
        #[pallet::weight(
            Weight::from_parts(80_000_000, 12_000).saturating_add(
                Weight::from_parts(40_000_000, 4_000)
                    .saturating_add(T::DbWeight::get().reads_writes(1, 1))
                    .saturating_mul(T::MaxRecipients::get() as u64)
            )
        )]
        #[frame_support::transactional]
        pub fn settle_session(origin: OriginFor<T>, session: u32) -> DispatchResult {
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            ensure_signed(origin)?;
            let (pool, year, at, _, recipients) =
                SessionAwards::<T>::get(session).ok_or(Error::<T>::Missing)?;
            ensure!(Self::now() >= at, Error::<T>::NotReady);
            let total = recipients
                .iter()
                .try_fold(0u128, |s, (_, a)| s.checked_add(*a))
                .ok_or(Error::<T>::Overflow)?;
            ensure!(!SessionPaid::<T>::get(session), Error::<T>::Duplicate);
            ensure!(
                !SessionSnapshotFailures::<T>::contains_key(session),
                Error::<T>::NotEligible
            );
            Self::release_commitment(pool, year, total)?;
            Self::spend_for_year(pool, year, &recipients)?;
            SessionPaid::<T>::insert(session, true);
            Self::deposit_event(Event::SessionRewarded { session });
            Ok(())
        }
        /// Anyone may advance final eligible jobs, but cannot supply fee/quality
        /// or reward amounts. All evidence comes from the runtime settlement reader.
        #[pallet::call_index(6)]
        #[pallet::weight(
            Weight::from_parts(30_000_000, 8_000).saturating_add(
                Weight::from_parts(50_000_000, 12_000)
                    .saturating_add(
                        Weight::from_parts(40_000_000, 4_000)
                            .saturating_add(T::DbWeight::get().reads_writes(1, 1))
                            .saturating_mul(T::MaxRecipients::get() as u64)
                    )
                    .saturating_mul(jobs.len() as u64)
            )
        )]
        pub fn settle_delivery(
            origin: OriginFor<T>,
            jobs: BoundedVec<[u8; 32], T::MaxRecipients>,
        ) -> DispatchResult {
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            ensure_signed(origin)?;
            Self::settle_sealed(jobs.into_inner())
        }
        /// Governance attests the COMPLETE eligible set for this closed fiscal
        /// year. The fixed budget and every role's allocation are immutable.
        #[pallet::call_index(11)]
        #[pallet::weight(
            Weight::from_parts(40_000_000, 12_000).saturating_add(
                Weight::from_parts(60_000_000, 16_000).saturating_mul(jobs.len() as u64)
            )
        )]
        #[frame_support::transactional]
        pub fn seal_delivery_period(
            origin: OriginFor<T>,
            period: u32,
            jobs: BoundedVec<[u8; 32], T::MaxRecipients>,
            budget: u128,
            evidence: [u8; 32],
        ) -> DispatchResult {
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            T::GovernanceOrigin::ensure_origin(origin)?;
            Self::require_commitment_ledger()?;
            ensure!(Self::now() >= PauseUntil::<T>::get(), Error::<T>::Paused);
            ensure!(evidence != [0; 32], Error::<T>::InvalidEvidence);
            ensure!(period < Self::year()?, Error::<T>::PeriodNotClosed);
            ensure!(
                !DeliveryPeriods::<T>::contains_key(period),
                Error::<T>::Duplicate
            );
            ensure!(!jobs.is_empty() && budget > 0, Error::<T>::ZeroAllocation);
            let mut seen = Vec::new();
            let mut entries = Vec::new();
            let mut caps = Vec::new();
            for job in &jobs {
                ensure!(
                    !seen.contains(job)
                        && !DeliveryPaid::<T>::get(job)
                        && !DeliveryAllocations::<T>::contains_key(job),
                    Error::<T>::Duplicate
                );
                seen.push(*job);
                let (fee, quality, roles) = T::SettlementEligibility::finalized_reward(*job)
                    .ok_or(Error::<T>::NotEligible)?;
                let total = roles
                    .iter()
                    .try_fold(0u128, |s, (_, v)| s.checked_add(*v))
                    .ok_or(Error::<T>::Overflow)?;
                ensure!(total > 0 && !roles.is_empty(), Error::<T>::ZeroAllocation);
                ensure!(
                    total <= T::Eta::get().mul_floor(quality.mul_floor(fee)),
                    Error::<T>::BudgetExceeded
                );
                for (who, amount) in roles {
                    entries.push((*job, who, amount));
                    caps.push(amount);
                }
                ensure!(
                    entries.len() <= T::MaxRecipients::get() as usize,
                    Error::<T>::InvalidRecipients
                );
            }
            let eligible_total = caps
                .iter()
                .try_fold(0u128, |s, v| s.checked_add(*v))
                .ok_or(Error::<T>::Overflow)?;
            ensure!(budget <= eligible_total, Error::<T>::BudgetExceeded);
            // Lock exactly the budget approved in the ballot; balance changes
            // during the vote cannot silently change its proportional ratio.
            let total_committed = Self::check_new_commitment(DELIVERY, budget)?;
            let committed = Committed::<T>::get(DELIVERY, period)
                .checked_add(budget)
                .ok_or(Error::<T>::Overflow)?;
            let used = AnnualPaid::<T>::get(DELIVERY, period)
                .checked_add(committed)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                used <= Budgets::<T>::get(DELIVERY, period).ok_or(Error::<T>::Missing)?
                    && used <= T::Policy::annual(DELIVERY, period),
                Error::<T>::BudgetExceeded
            );
            let amounts = proportional_caps(&caps, budget).ok_or(Error::<T>::Overflow)?;
            ensure!(
                caps.iter()
                    .zip(&amounts)
                    .all(|(cap, amount)| *cap == 0 || *amount > 0),
                Error::<T>::ZeroAllocation
            );
            let mut allocated = 0u128;
            for job in &jobs {
                let recipients: Vec<_> = entries
                    .iter()
                    .zip(&amounts)
                    .filter_map(|((id, who, _), amount)| {
                        if id == job && *amount > 0 {
                            Some((who.clone(), *amount))
                        } else {
                            None
                        }
                    })
                    .collect();
                let job_total = recipients
                    .iter()
                    .try_fold(0u128, |s, (_, v)| s.checked_add(*v))
                    .ok_or(Error::<T>::Overflow)?;
                ensure!(job_total > 0, Error::<T>::ZeroAllocation);
                allocated = allocated
                    .checked_add(job_total)
                    .ok_or(Error::<T>::Overflow)?;
                DeliveryAllocations::<T>::insert(
                    job,
                    (
                        period,
                        BoundedVec::<_, T::MaxRecipients>::try_from(recipients)
                            .map_err(|_| Error::<T>::InvalidRecipients)?,
                    ),
                );
            }
            // Integer dust stays uncommitted in the pool, never awarded to a keeper.
            let dust = budget.checked_sub(allocated).ok_or(Error::<T>::Overflow)?;
            Committed::<T>::insert(
                DELIVERY,
                period,
                committed.checked_sub(dust).ok_or(Error::<T>::Overflow)?,
            );
            TotalCommitted::<T>::insert(
                DELIVERY,
                total_committed
                    .checked_sub(dust)
                    .ok_or(Error::<T>::Overflow)?,
            );
            DeliveryPeriods::<T>::insert(
                period,
                DeliveryPeriod {
                    jobs,
                    evidence,
                    approved_budget: budget,
                    eligible_total,
                    allocated_total: allocated,
                },
            );
            Self::deposit_event(Event::DeliveryPeriodSealed {
                period,
                budget,
                allocated,
                evidence,
            });
            Ok(())
        }
        /// Bounded one-time reconciliation for old unpublished economics state.
        /// Larger/corrupt histories require a separate audited migration/reset.
        #[pallet::call_index(12)]
        #[pallet::weight(Weight::from_parts(40_000_000,8_000).saturating_mul(T::MaxRecipients::get() as u64 + 1))]
        #[frame_support::transactional]
        pub fn reconcile_commitments(origin: OriginFor<T>, evidence: [u8; 32]) -> DispatchResult {
            T::GovernanceOrigin::ensure_origin(origin)?;
            ensure!(evidence != [0; 32], Error::<T>::InvalidEvidence);
            ensure!(
                !CommitmentLedgerVersion::<T>::exists(),
                Error::<T>::Duplicate
            );
            use frame_support::storage::StoragePrefixedMap;
            let prefix = <Committed<T> as StoragePrefixedMap<u128>>::final_prefix();
            ensure!(
                !sp_io::storage::exists(&prefix),
                Error::<T>::InvalidEvidence
            );
            let mut cursor = prefix.to_vec();
            let mut count = 0u32;
            let mut totals = [0u128; 8];
            while let Some(key) = sp_io::storage::next_key(&cursor) {
                if !key.starts_with(&prefix) {
                    break;
                }
                count = count.checked_add(1).ok_or(Error::<T>::Overflow)?;
                ensure!(
                    count <= T::MaxRecipients::get(),
                    Error::<T>::TooManyLegacyEntries
                );
                ensure!(key.len() == prefix.len() + 21, Error::<T>::InvalidEvidence);
                let pool = key[prefix.len() + 8];
                let year = u32::decode_all(&mut &key[prefix.len() + 17..])
                    .map_err(|_| Error::<T>::InvalidEvidence)?;
                ensure!(
                    pool <= PROTOCOL_REVENUE && key == Committed::<T>::hashed_key_for(pool, year),
                    Error::<T>::InvalidEvidence
                );
                let raw = sp_io::storage::get(&key).ok_or(Error::<T>::Missing)?;
                let amount =
                    u128::decode_all(&mut &raw[..]).map_err(|_| Error::<T>::InvalidEvidence)?;
                let used = AnnualPaid::<T>::get(pool, year)
                    .checked_add(amount)
                    .ok_or(Error::<T>::Overflow)?;
                ensure!(
                    used <= Budgets::<T>::get(pool, year).ok_or(Error::<T>::Missing)?
                        && used <= T::Policy::annual(pool, year),
                    Error::<T>::BudgetExceeded
                );
                totals[pool as usize] = totals[pool as usize]
                    .checked_add(amount)
                    .ok_or(Error::<T>::Overflow)?;
                cursor = key;
            }
            for (pool, total) in totals.into_iter().enumerate() {
                let pool = pool as u8;
                ensure!(
                    pool >= VALIDATOR_FEES
                        || Paid::<T>::get(pool)
                            .checked_add(total)
                            .ok_or(Error::<T>::Overflow)?
                            <= T::Policy::principal(pool),
                    Error::<T>::BudgetExceeded
                );
                ensure!(
                    Self::available_funds(pool) >= total,
                    Error::<T>::BudgetExceeded
                );
                TotalCommitted::<T>::insert(pool, total);
            }
            CommitmentLedgerVersion::<T>::put(1);
            Self::deposit_event(Event::CommitmentsReconciled { evidence });
            Ok(())
        }
        /// Immutable grants of vested principal; no immediate team unlock.
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(20_000_000, 4_000))]
        pub fn allocate_team(
            origin: OriginFor<T>,
            beneficiary: T::AccountId,
            amount: u128,
        ) -> DispatchResult {
            T::GovernanceOrigin::ensure_origin(origin)?;
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            Self::require_commitment_ledger()?;
            ensure!(Self::now() >= PauseUntil::<T>::get(), Error::<T>::Paused);
            ensure!(amount > 0, Error::<T>::ZeroAllocation);
            ensure!(
                !TeamAllocations::<T>::contains_key(&beneficiary),
                Error::<T>::Duplicate
            );
            let total = TeamAllocated::<T>::get()
                .checked_add(amount)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                total <= T::Policy::principal(TEAM),
                Error::<T>::BudgetExceeded
            );
            let outstanding = total.saturating_sub(Paid::<T>::get(TEAM));
            ensure!(
                T::Currency::free_balance(&Self::account(TEAM))
                    .saturating_sub(T::Currency::minimum_balance())
                    >= outstanding,
                Error::<T>::BudgetExceeded
            );
            TeamAllocated::<T>::put(total);
            TeamAllocations::<T>::insert(&beneficiary, amount);
            Self::deposit_event(Event::TeamAllocation {
                beneficiary,
                amount,
            });
            Ok(())
        }
        #[pallet::call_index(5)]
        #[pallet::weight(Weight::from_parts(35_000_000, 6_000))]
        #[frame_support::transactional]
        pub fn claim_team(origin: OriginFor<T>) -> DispatchResult {
            ensure!(T::RewardsActive::get(), Error::<T>::RewardsHalted);
            let beneficiary = ensure_signed(origin)?;
            let principal = TeamAllocations::<T>::get(&beneficiary).ok_or(Error::<T>::Missing)?;
            ensure!(T::BlocksPerYear::get() > 0, Error::<T>::InvalidPolicy);
            let month = ((u128::from(Self::now()) * 12) / u128::from(T::BlocksPerYear::get()))
                .min(u128::from(u32::MAX)) as u32;
            let entitlement = vested(principal, month);
            let amount = entitlement
                .checked_sub(TeamClaimed::<T>::get(&beneficiary))
                .ok_or(Error::<T>::Overflow)?;
            ensure!(amount > 0, Error::<T>::NotReady);
            let paid = Paid::<T>::get(TEAM)
                .checked_add(amount)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                paid <= vested(T::Policy::principal(TEAM), month),
                Error::<T>::BudgetExceeded
            );
            T::Currency::transfer(
                &Self::account(TEAM),
                &beneficiary,
                amount,
                ExistenceRequirement::KeepAlive,
            )?;
            Paid::<T>::insert(TEAM, paid);
            TeamClaimed::<T>::insert(&beneficiary, entitlement);
            Self::deposit_event(Event::TeamClaimed {
                beneficiary,
                amount,
            });
            Ok(())
        }
    }
    impl<T: Config> Pallet<T> {
        /// Consensus-safe recording hook: records any rejection, never panics,
        /// and permanently excludes a failed snapshot from service eligibility.
        pub fn record_session_snapshot_or_failure(session: u32, authorities: Vec<T::AccountId>) {
            if SessionSnapshotFailures::<T>::contains_key(session) {
                return;
            }
            let code = if CompletedSessionAuthorities::<T>::contains_key(session) {
                1
            } else if authorities.is_empty() {
                2
            } else if authorities.len() > T::MaxRecipients::get() as usize {
                3
            } else if authorities
                .iter()
                .enumerate()
                .any(|(i, a)| authorities[..i].contains(a))
            {
                4
            } else {
                5
            };
            if Self::record_completed_session(session, authorities).is_err() {
                SessionSnapshotFailures::<T>::insert(session, code);
                Self::deposit_event(Event::SessionSnapshotFailed { session, code });
            }
        }
        /// Trusted runtime SessionManager::end_session hook. Call using the
        /// actual retiring Session::validators BEFORE rotation, never user input.
        pub fn record_completed_session(
            session: u32,
            authorities: Vec<T::AccountId>,
        ) -> DispatchResult {
            ensure!(
                !SessionSnapshotFailures::<T>::contains_key(session),
                Error::<T>::NotEligible
            );
            ensure!(
                !CompletedSessionAuthorities::<T>::contains_key(session),
                Error::<T>::Duplicate
            );
            ensure!(!authorities.is_empty(), Error::<T>::InvalidRecipients);
            let bounded: BoundedVec<_, T::MaxRecipients> = authorities
                .try_into()
                .map_err(|_| Error::<T>::InvalidRecipients)?;
            for (i, who) in bounded.iter().enumerate() {
                ensure!(!bounded[..i].contains(who), Error::<T>::InvalidRecipients);
            }
            CompletedSessionAuthorities::<T>::insert(session, bounded);
            Self::deposit_event(Event::SessionRecorded { session });
            Ok(())
        }
        pub fn account(pool: u8) -> T::AccountId {
            T::PalletId::get().into_sub_account_truncating(pool)
        }
        fn now() -> u64 {
            frame_system::Pallet::<T>::block_number().saturated_into()
        }
        pub fn year() -> Result<u32, DispatchError> {
            let n = T::BlocksPerYear::get();
            ensure!(n > 0, Error::<T>::InvalidPolicy);
            u32::try_from(Self::now() / n).map_err(|_| Error::<T>::Overflow.into())
        }
        fn require_commitment_ledger() -> DispatchResult {
            ensure!(
                CommitmentLedgerVersion::<T>::get() == Some(1),
                Error::<T>::CommitmentMigrationRequired
            );
            Ok(())
        }
        fn available_funds(pool: u8) -> u128 {
            T::Currency::free_balance(&Self::account(pool))
                .saturating_sub(T::Currency::minimum_balance())
        }
        fn check_new_commitment(pool: u8, amount: u128) -> Result<u128, DispatchError> {
            Self::require_commitment_ledger()?;
            let total = TotalCommitted::<T>::get(pool)
                .checked_add(amount)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                Self::available_funds(pool) >= total,
                Error::<T>::BudgetExceeded
            );
            ensure!(
                pool >= VALIDATOR_FEES
                    || Paid::<T>::get(pool)
                        .checked_add(total)
                        .ok_or(Error::<T>::Overflow)?
                        <= T::Policy::principal(pool),
                Error::<T>::BudgetExceeded
            );
            Ok(total)
        }
        fn release_commitment(pool: u8, year: u32, amount: u128) -> DispatchResult {
            Self::require_commitment_ledger()?;
            Committed::<T>::try_mutate(pool, year, |v| -> DispatchResult {
                *v = v.checked_sub(amount).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            TotalCommitted::<T>::try_mutate(pool, |v| -> DispatchResult {
                *v = v.checked_sub(amount).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Ok(())
        }
        #[frame_support::transactional]
        fn settle_sealed(jobs: Vec<[u8; 32]>) -> DispatchResult {
            Self::require_commitment_ledger()?;
            ensure!(!jobs.is_empty(), Error::<T>::InvalidRecipients);
            let mut seen = Vec::new();
            for job in jobs {
                ensure!(
                    !seen.contains(&job) && !DeliveryPaid::<T>::get(job),
                    Error::<T>::Duplicate
                );
                seen.push(job);
                let (period, recipients) =
                    DeliveryAllocations::<T>::get(job).ok_or(Error::<T>::UnsealedDelivery)?;
                let total = recipients
                    .iter()
                    .try_fold(0u128, |s, (_, v)| s.checked_add(*v))
                    .ok_or(Error::<T>::Overflow)?;
                ensure!(total > 0, Error::<T>::ZeroAllocation);
                Self::release_commitment(DELIVERY, period, total)?;
                Self::spend_for_year(DELIVERY, period, &recipients)?;
                DeliveryPaid::<T>::insert(job, true);
                Self::deposit_event(Event::DeliveryRewarded { job });
            }
            Ok(())
        }
        /// Fail-closed bounded source for typed-governance beneficiary recusal.
        pub fn seal_recused_accounts(
            jobs: &[[u8; 32]],
        ) -> Result<Vec<T::AccountId>, DispatchError> {
            ensure!(
                !jobs.is_empty() && jobs.len() <= T::MaxRecipients::get() as usize,
                Error::<T>::InvalidRecipients
            );
            let mut accounts = Vec::new();
            let mut count = 0usize;
            for job in jobs {
                let roles = if let Some((_, roles)) = DeliveryAllocations::<T>::get(job) {
                    roles.into_inner()
                } else {
                    T::SettlementEligibility::finalized_reward(*job)
                        .ok_or(Error::<T>::NotEligible)?
                        .2
                };
                count = count.checked_add(roles.len()).ok_or(Error::<T>::Overflow)?;
                ensure!(
                    count <= T::MaxRecipients::get() as usize,
                    Error::<T>::InvalidRecipients
                );
                for (who, _) in roles {
                    if !accounts.contains(&who) {
                        accounts.push(who);
                    }
                }
            }
            Ok(accounts)
        }
        pub(crate) fn spend(pool: u8, recipients: &[(T::AccountId, u128)]) -> DispatchResult {
            Self::spend_for_year(pool, Self::year()?, recipients)
        }
        fn spend_for_year(
            pool: u8,
            year: u32,
            recipients: &[(T::AccountId, u128)],
        ) -> DispatchResult {
            Self::require_commitment_ledger()?;
            ensure!(
                !recipients.is_empty() && recipients.len() <= T::MaxRecipients::get() as usize,
                Error::<T>::InvalidRecipients
            );
            let total = recipients
                .iter()
                .try_fold(0u128, |s, (_, v)| s.checked_add(*v))
                .ok_or(Error::<T>::Overflow)?;
            let annual = AnnualPaid::<T>::get(pool, year)
                .checked_add(total)
                .ok_or(Error::<T>::Overflow)?;
            let paid = Paid::<T>::get(pool)
                .checked_add(total)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                annual
                    .checked_add(Committed::<T>::get(pool, year))
                    .ok_or(Error::<T>::Overflow)?
                    <= Budgets::<T>::get(pool, year).ok_or(Error::<T>::Missing)?,
                Error::<T>::BudgetExceeded
            );
            ensure!(
                annual <= T::Policy::annual(pool, year)
                    && (pool >= VALIDATOR_FEES
                        || paid
                            .checked_add(TotalCommitted::<T>::get(pool))
                            .ok_or(Error::<T>::Overflow)?
                            <= T::Policy::principal(pool)),
                Error::<T>::BudgetExceeded
            );
            ensure!(
                Self::available_funds(pool)
                    >= total
                        .checked_add(TotalCommitted::<T>::get(pool))
                        .ok_or(Error::<T>::Overflow)?,
                Error::<T>::BudgetExceeded
            );
            for (who, amount) in recipients {
                T::Currency::transfer(
                    &Self::account(pool),
                    who,
                    *amount,
                    ExistenceRequirement::KeepAlive,
                )?;
            }
            AnnualPaid::<T>::insert(pool, year, annual);
            Paid::<T>::insert(pool, paid);
            Ok(())
        }
        /// Trusted consensus service hook: performance evidence is supplied by runtime;
        /// session uniqueness spans reserve and earned-fee pools.
        #[frame_support::transactional]
        pub fn pay_session(
            session: u32,
            pool: u8,
            recipients: Vec<(T::AccountId, u128)>,
        ) -> DispatchResult {
            ensure!(
                pool == CONSENSUS || pool == VALIDATOR_FEES,
                Error::<T>::InvalidPool
            );
            ensure!(!SessionPaid::<T>::get(session), Error::<T>::Duplicate);
            ensure!(
                !SessionSnapshotFailures::<T>::contains_key(session),
                Error::<T>::NotEligible
            );
            Self::spend(pool, &recipients)?;
            SessionPaid::<T>::insert(session, true);
            Self::deposit_event(Event::SessionRewarded { session });
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests;

/// Candidate only, not genesis issuance or an adopted runtime policy.
pub const CANDIDATE_SUPPLY_CAP: u128 = 1_000_000_000 * 1_000_000_000_000;
/// Tracks all minted units; burning cannot restore mint capacity. Currency mint
/// entry points (including privileged balances adjustments and migrations) must
/// use this guard to claim a chain-wide cap; this pallet does not make that claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuanceLedger {
    pub lifetime_minted: u128,
    pub lifetime_burned: u128,
}
impl IssuanceLedger {
    pub fn record_mint(&mut self, amount: u128, cap: u128) -> Result<(), &'static str> {
        let next = self
            .lifetime_minted
            .checked_add(amount)
            .ok_or("issuance overflow")?;
        if next > cap {
            return Err("lifetime supply cap");
        }
        self.lifetime_minted = next;
        Ok(())
    }
    pub fn record_burn(&mut self, amount: u128) -> Result<(), &'static str> {
        let next = self
            .lifetime_burned
            .checked_add(amount)
            .ok_or("burn overflow")?;
        if next > self.lifetime_minted {
            return Err("burn exceeds issuance");
        }
        self.lifetime_burned = next;
        Ok(())
    }
    pub fn outstanding(&self) -> u128 {
        self.lifetime_minted - self.lifetime_burned
    }
}

/// Optional candidate fee adapter. Wiring this explicitly adopts the 60/40 gas
/// split; it must not be silently enabled as production policy. Only existing
/// negative imbalances are resolved, so no fresh CMP is created. Gas receipts
/// never become delivery eligibility.
pub struct CandidateFeeHandler<T>(core::marker::PhantomData<T>);
impl<T: Config>
    frame_support::traits::OnUnbalanced<<T::Currency as Currency<T::AccountId>>::NegativeImbalance>
    for CandidateFeeHandler<T>
{
    fn on_nonzero_unbalanced(amount: <T::Currency as Currency<T::AccountId>>::NegativeImbalance) {
        use frame_support::traits::Imbalance;
        let (validator, treasury) = amount.ration(60, 40);
        T::Currency::resolve_creating(&Pallet::<T>::account(VALIDATOR_FEES), validator);
        T::Currency::resolve_creating(&Pallet::<T>::account(PROTOCOL_REVENUE), treasury);
    }
}

/// Candidate schedules for review/simulation only. Runtime must explicitly
/// select this policy after supply/migration approval; zero-indexed years.
pub struct CandidatePolicy;
impl BudgetPolicy for CandidatePolicy {
    fn principal(pool: u8) -> u128 {
        let millions = match pool {
            DELIVERY => 450,
            TREASURY => 200,
            TEAM => 150,
            CONSENSUS => 100,
            RESEARCH | ONBOARDING => 50,
            _ => 0,
        };
        millions * 1_000_000 * 1_000_000_000_000
    }
    fn annual(pool: u8, year: u32) -> u128 {
        let millions = match pool {
            DELIVERY => [90, 80, 70, 60, 50, 40, 30, 30]
                .get(year as usize)
                .copied()
                .unwrap_or(0),
            TREASURY => 40,
            CONSENSUS => [30, 25, 20, 15, 10]
                .get(year as usize)
                .copied()
                .unwrap_or(0),
            RESEARCH | ONBOARDING => 10,
            _ => 0,
        };
        millions * 1_000_000 * 1_000_000_000_000
    }
}
/// Scale allocation to inherited balances before adoption. Floors preserve the
/// cap and leave indivisible units unallocated; no inheritance is auto-approved.
pub fn scaled_candidate_principal(pool: u8, inherited: u128) -> Option<u128> {
    let remainder = CANDIDATE_SUPPLY_CAP.checked_sub(inherited)?;
    let weight = match pool {
        DELIVERY => 45,
        TREASURY => 20,
        TEAM => 15,
        CONSENSUS => 10,
        RESEARCH | ONBOARDING => 5,
        _ => return None,
    };
    Some((remainder / 100) * weight + (remainder % 100) * weight / 100)
}

/// Exact floor(a*b/d) for a,b <= d without overflowing u128 intermediates.
fn bounded_mul_div(a: u128, b: u128, d: u128) -> u128 {
    debug_assert!(d > 0 && a <= d && b <= d);
    let mut quotient = 0u128;
    let mut remainder = 0u128;
    for bit in (0..128).rev() {
        quotient *= 2;
        if remainder >= d - remainder {
            remainder -= d - remainder;
            quotient += 1;
        } else {
            remainder *= 2;
        }
        if (a >> bit) & 1 == 1 {
            if remainder >= d - b {
                remainder -= d - b;
                quotient += 1;
            } else {
                remainder += b;
            }
        }
    }
    quotient
}
/// A reproducible common scaling ratio. Floors leave all remainder in the pool.
pub fn proportional_caps(caps: &[u128], budget: u128) -> Option<Vec<u128>> {
    let total = caps.iter().try_fold(0u128, |s, v| s.checked_add(*v))?;
    if total <= budget {
        return Some(caps.to_vec());
    }
    Some(
        caps.iter()
            .map(|v| bounded_mul_div(*v, budget, total))
            .collect(),
    )
}

/// Credit-compatible version for transaction_payment::FungibleAdapter. Seed
/// these sovereign accounts above ED before enabling the policy; unresolvable
/// dust is burned using the currency's standard OnDropCredit behavior.
pub struct CandidateCreditFeeHandler<T, F>(core::marker::PhantomData<(T, F)>);
impl<T, F>
    frame_support::traits::OnUnbalanced<frame_support::traits::fungible::Credit<T::AccountId, F>>
    for CandidateCreditFeeHandler<T, F>
where
    T: Config,
    F: frame_support::traits::fungible::Balanced<T::AccountId, Balance = u128>,
{
    fn on_nonzero_unbalanced(amount: frame_support::traits::fungible::Credit<T::AccountId, F>) {
        use frame_support::traits::Imbalance;
        let (validator, treasury) = amount.ration(60, 40);
        let _ = F::resolve(&Pallet::<T>::account(VALIDATOR_FEES), validator);
        let _ = F::resolve(&Pallet::<T>::account(PROTOCOL_REVENUE), treasury);
    }
}

impl<T: Config> CompletedSessions<T::AccountId> for Pallet<T> {
    fn authorities(session: u32) -> Option<Vec<T::AccountId>> {
        if SessionSnapshotFailures::<T>::contains_key(session) {
            return None;
        }
        CompletedSessionAuthorities::<T>::get(session).map(|a| a.into_inner())
    }
}
