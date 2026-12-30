#![cfg_attr(not(feature = "std"), no_std)]
//! Native pre-funded V0 settlement. Separate sovereign pools isolate customer,
//! performance and challenge money. No issuance, reward minting or root payout.
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{
    PalletId,
    pallet_prelude::*,
    traits::{Currency, ExistenceRequirement},
};
use frame_system::pallet_prelude::*;
pub use pallet::*;
use sp_core::{H256, sr25519};
use sp_runtime::{
    Permill,
    traits::{AccountIdConversion, CheckedAdd, Zero},
};

#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub struct Ledger<Account> {
    pub customer: Account,
    pub spec_hash: H256,
    pub cancelled: bool,
    pub protocol_funded: bool,
    pub test_job: bool,
    pub deposited: u128,
    pub available: u128,
    pub locked: u128,
    pub pending: u128,
    pub claimable: u128,
    pub withdrawn: u128,
    pub refunded: u128,
}
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub enum ServiceKind {
    Compute,
    Audit,
    ProtocolFee,
    ValidatorFee,
    Risk,
    Storage,
}
#[derive(
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
)]
pub enum Maturity {
    SuccessOnly,
    IndependentEvidence,
}
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub struct Contract<Account, Block> {
    pub service: ServiceKind,
    pub maturity: Maturity,
    pub provider: Account,
    pub signing_key: [u8; 32],
    pub beneficiary: Account,
    pub verifier: Account,
    pub arbitrator: Account,
    pub quote_hash: H256,
    pub image_digest: H256,
    pub input_manifest_hash: H256,
    /// An independent audit contract references the main unit; its payment is independent.
    pub parent_unit: Option<H256>,
    pub audit_scope: H256,
    pub parent_receipt: H256,
    pub required_audits: u8,
    pub generation: u32,
    pub price: u128,
    pub liability: u128,
    pub submit_by: Block,
    pub verify_by: Block,
    pub challenge_period: Block,
    pub arbitrate_by: Block,
    pub challenge_deposit: u128,
}
#[derive(
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
)]
pub enum Outcome {
    Pass,
    Fail,
    Inconclusive,
}
#[derive(
    Clone,
    Copy,
    Encode,
    Decode,
    DecodeWithMemTracking,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
)]
pub enum State {
    Offered,
    Reserved,
    Pending,
    Verified,
    Disputed,
    Claimable,
    Paid,
    Refunded,
}
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub struct Unit<Account, Block> {
    pub terms: Contract<Account, Block>,
    pub state: State,
    pub receipt_hash: H256,
    pub outcome: Outcome,
    pub challenge_until: Block,
    pub challenger: Option<Account>,
    pub verification_evidence: H256,
    pub challenge_evidence: H256,
    pub challenge_reason: u8,
    pub arbitration_evidence: H256,
    pub verifier_liability: u128,
    pub arbitrator_liability: u128,
}
/// SCALE encoding of this structure, prefixed by RECEIPT_DOMAIN, is signed.
#[derive(
    Clone, Encode, Decode, DecodeWithMemTracking, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub struct Receipt {
    pub genesis_hash: H256,
    pub job_id: H256,
    pub unit_id: H256,
    pub reservation_id: H256,
    pub provider_key: [u8; 32],
    pub generation: u32,
    pub quote_hash: H256,
    pub image_digest: H256,
    pub input_manifest_hash: H256,
    pub output_manifest_hash: H256,
    pub charge_raw: u128,
    pub usage_counter: u64,
    pub nonce: u64,
    pub evidence_hash: H256,
}
pub type ContractBundle<T> = BoundedVec<
    (
        H256,
        Contract<<T as frame_system::Config>::AccountId, BlockNumberFor<T>>,
    ),
    ConstU32<16>,
>;
pub const RECEIPT_DOMAIN: &[u8] = b"FLCHAIN_COMPUTE_RECEIPT_V1";
impl Receipt {
    pub fn signing_payload(&self) -> sp_runtime::Vec<u8> {
        let mut b = RECEIPT_DOMAIN.to_vec();
        b.extend(self.encode());
        b
    }
}

// Fixed-size signed evidence keeps the public SCALE call interface direct.
#[allow(clippy::large_enum_variant)]
#[frame_support::pallet]
pub mod pallet {
    use super::*;
    #[pallet::config]
    pub trait Config: frame_system::Config {
        type RewardsActive: Get<bool>;
        type EmergencyOrigin: EnsureOrigin<Self::RuntimeOrigin>;
        #[pallet::constant]
        type MaxPause: Get<BlockNumberFor<Self>>;
        /// Maximum reservation-to-arbitration lifetime, for newly offered quotes.
        #[pallet::constant]
        type MaxContractDuration: Get<BlockNumberFor<Self>>;
        type Currency: Currency<Self::AccountId, Balance = u128>;
        #[pallet::constant]
        type Enable: Get<bool>;
        #[pallet::constant]
        type EscrowId: Get<PalletId>;
        #[pallet::constant]
        type RevenueAccount: Get<Self::AccountId>;
        #[pallet::constant]
        type ValidationLiability: Get<u128>;
        type ValidatorRevenueAccount: Get<Self::AccountId>;
        type RiskAccount: Get<Self::AccountId>;
        #[pallet::constant]
        type BondId: Get<PalletId>;
        #[pallet::constant]
        type DisputeId: Get<PalletId>;
        #[pallet::constant]
        type Gamma: Get<Permill>;
    }
    #[pallet::pallet]
    pub struct Pallet<T>(_);
    #[pallet::storage]
    pub type JobUnits<T: Config> =
        StorageMap<_, Blake2_128Concat, H256, BoundedVec<H256, ConstU32<64>>, ValueQuery>;
    #[pallet::storage]
    pub type PaidProtocolRevenue<T: Config> =
        StorageMap<_, Blake2_128Concat, H256, u128, ValueQuery>;
    #[pallet::storage]
    pub type PaidRoleRevenue<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, H256, Blake2_128Concat, u8, u128, ValueQuery>;
    #[pallet::storage]
    pub type CommercialApproval<T: Config> = StorageMap<_, Blake2_128Concat, H256, H256>;
    #[pallet::storage]
    pub type PauseUntil<T: Config> = StorageValue<_, BlockNumberFor<T>, ValueQuery>;
    #[pallet::storage]
    pub type Enabled<T: Config> = StorageValue<_, bool, ValueQuery>;
    #[pallet::genesis_config]
    #[derive(frame_support::DefaultNoBound)]
    pub struct GenesisConfig<T: Config> {
        pub enabled: bool,
        #[serde(skip)]
        pub _marker: core::marker::PhantomData<T>,
    }
    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            Enabled::<T>::put(self.enabled && T::Enable::get());
        }
    }
    #[pallet::storage]
    pub type Providers<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, ([u8; 32], T::AccountId, H256, H256)>;
    #[pallet::storage]
    pub type SigningKeys<T: Config> = StorageMap<_, Blake2_128Concat, [u8; 32], T::AccountId>;
    /// Roles cannot share a collateral identity: provider=1, acceptance=2, arbitration=3.
    #[pallet::storage]
    pub type Roles<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u8, ValueQuery>;
    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        CommercialAttested {
            job: H256,
            evidence: H256,
        },
        AdmissionPaused {
            until: BlockNumberFor<T>,
        },
        EquivocationProven {
            job: H256,
            unit: H256,
            compensation: u128,
        },
        JobFunded {
            job: H256,
            customer: T::AccountId,
            amount: u128,
        },
        ProviderRegistered {
            provider: T::AccountId,
        },
        Reserved {
            job: H256,
            unit: H256,
        },
        Accepted {
            job: H256,
            unit: H256,
        },
        ReceiptSubmitted {
            job: H256,
            unit: H256,
            receipt: H256,
        },
        Verified {
            job: H256,
            unit: H256,
            outcome: Outcome,
        },
        Challenged {
            job: H256,
            unit: H256,
        },
        Settled {
            job: H256,
            unit: H256,
            pay: bool,
        },
        Claimed {
            job: H256,
            unit: H256,
            amount: u128,
        },
        Refunded {
            job: H256,
            amount: u128,
        },
        Cancelled {
            job: H256,
        },
        RoleContractApproved {
            job: H256,
            unit: H256,
            role: u8,
            quote_hash: H256,
            liability: u128,
        },
        RoleContractWithdrawn {
            job: H256,
            unit: H256,
            role: u8,
            quote_hash: H256,
            liability: u128,
        },
    }

    #[pallet::storage]
    pub type Jobs<T: Config> = StorageMap<_, Blake2_128Concat, H256, Ledger<T::AccountId>>;
    #[pallet::storage]
    pub type AuditChildren<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        H256,
        Blake2_128Concat,
        H256,
        BoundedVec<H256, ConstU32<16>>,
        ValueQuery,
    >;
    #[pallet::storage]
    pub type Units<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        H256,
        Blake2_128Concat,
        H256,
        Unit<T::AccountId, BlockNumberFor<T>>,
    >;
    /// A role registration is not consent. Exact per-offer consent is consumed
    /// only by a successful atomic provider acceptance.
    #[pallet::storage]
    pub type RoleApprovals<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, H256, Blake2_128Concat, (H256, u8), (H256, u128)>;
    #[pallet::storage]
    pub type Bonds<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;
    #[pallet::storage]
    pub type Liabilities<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;
    #[pallet::storage]
    pub type EscrowObligation<T: Config> = StorageValue<_, u128, ValueQuery>;
    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn integrity_test() {
            let accounts = [
                Self::escrow_account(),
                Self::bond_account(),
                Self::dispute_account(),
                Self::revenue_account(),
                T::ValidatorRevenueAccount::get(),
                T::RiskAccount::get(),
            ];
            for (i, a) in accounts.iter().enumerate() {
                for b in &accounts[i + 1..] {
                    assert!(a != b, "compute sovereign accounts must be distinct");
                }
            }
        }
    }
    #[pallet::error]
    pub enum Error<T> {
        Disabled,
        Unknown,
        Exists,
        Unauthorized,
        InvalidTerms,
        InvalidState,
        InsufficientBudget,
        Overflow,
        BondCoverage,
        Deadline,
        BadReceipt,
        BadSignature,
        MissingEvidence,
        NoChallenge,
        Insolvent,
        MissingRoleApproval,
        QuoteMismatch,
        RewardsHalted,
    }
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(60_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn create_job(
            origin: OriginFor<T>,
            job: H256,
            spec_hash: H256,
            budget: u128,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(!Jobs::<T>::contains_key(job), Error::<T>::Exists);
            ensure!(
                budget > 0 && spec_hash != H256::zero(),
                Error::<T>::InvalidTerms
            );
            Self::transfer(&who, &Self::escrow_account(), budget)?;
            EscrowObligation::<T>::try_mutate(|v| -> DispatchResult {
                *v = Self::add(*v, budget)?;
                Ok(())
            })?;
            Jobs::<T>::insert(
                job,
                Ledger {
                    customer: who.clone(),
                    spec_hash,
                    cancelled: false,
                    protocol_funded: false,
                    test_job: true,
                    deposited: budget,
                    available: budget,
                    locked: 0,
                    pending: 0,
                    claimable: 0,
                    withdrawn: 0,
                    refunded: 0,
                },
            );
            Self::deposit_event(Event::JobFunded {
                job,
                customer: who,
                amount: budget,
            });
            Ok(())
        }
        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(50_000_000, 6_000))]
        #[frame_support::transactional]
        pub fn bond(origin: OriginFor<T>, amount: u128) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(amount > 0, Error::<T>::InvalidTerms);
            Self::transfer(&who, &Self::bond_account(), amount)?;
            Bonds::<T>::try_mutate(who, |v| -> DispatchResult {
                *v = Self::add(*v, amount)?;
                Ok(())
            })
        }
        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(50_000_000, 6_000))]
        #[frame_support::transactional]
        pub fn unbond(origin: OriginFor<T>, amount: u128) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0, Error::<T>::InvalidTerms);
            let left = Bonds::<T>::get(&who)
                .checked_sub(amount)
                .ok_or(Error::<T>::BondCoverage)?;
            ensure!(
                left >= Self::coverage(Liabilities::<T>::get(&who))?,
                Error::<T>::BondCoverage
            );
            Bonds::<T>::insert(&who, left);
            Self::transfer(&Self::bond_account(), &who, amount)
        }
        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(70_000_000, 12_000))]
        #[frame_support::transactional]
        pub fn reserve(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            terms: Contract<T::AccountId, BlockNumberFor<T>>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(!Units::<T>::contains_key(job, unit), Error::<T>::Exists);
            let now = frame_system::Pallet::<T>::block_number();
            let max_deadline = now
                .checked_add(&T::MaxContractDuration::get())
                .ok_or(Error::<T>::Overflow)?;
            ensure!(terms.arbitrate_by <= max_deadline, Error::<T>::InvalidTerms);
            ensure!(
                terms.price > 0
                    && terms.liability > 0
                    && terms.submit_by > now
                    && terms.verify_by > terms.submit_by
                    && !terms.challenge_period.is_zero()
                    && terms
                        .verify_by
                        .checked_add(&terms.challenge_period)
                        .is_some_and(|v| v < terms.arbitrate_by)
                    && terms.challenge_deposit > 0
                    && terms.quote_hash != H256::zero(),
                Error::<T>::InvalidTerms
            );
            ensure!(
                terms.provider != terms.verifier
                    && terms.provider != terms.arbitrator
                    && terms.beneficiary != terms.verifier
                    && terms.beneficiary != terms.arbitrator
                    && terms.verifier != terms.arbitrator
                    && who != terms.verifier
                    && who != terms.arbitrator
                    && !Self::is_sovereign_pot(&terms.beneficiary),
                Error::<T>::InvalidTerms
            );
            ensure!(
                terms.quote_hash == Self::quote_hash(job, unit, &terms),
                Error::<T>::InvalidTerms
            );
            if terms.service == ServiceKind::ProtocolFee {
                ensure!(
                    terms.beneficiary == Self::revenue_account()
                        && terms.maturity == Maturity::SuccessOnly
                        && terms.parent_unit.is_some(),
                    Error::<T>::InvalidTerms
                );
            }
            if matches!(terms.service, ServiceKind::ValidatorFee | ServiceKind::Risk) {
                let beneficiary = if terms.service == ServiceKind::ValidatorFee {
                    T::ValidatorRevenueAccount::get()
                } else {
                    T::RiskAccount::get()
                };
                ensure!(
                    terms.beneficiary == beneficiary
                        && terms.maturity == Maturity::SuccessOnly
                        && terms.parent_unit.is_some(),
                    Error::<T>::InvalidTerms
                );
            }
            if terms.service == ServiceKind::Audit {
                ensure!(
                    terms.parent_unit.is_some() && terms.maturity == Maturity::IndependentEvidence,
                    Error::<T>::InvalidTerms
                );
            }
            let profile = Providers::<T>::get(&terms.provider).ok_or(Error::<T>::Unauthorized)?;
            ensure!(
                profile.0 == terms.signing_key && profile.1 == terms.beneficiary,
                Error::<T>::InvalidTerms
            );
            Self::lock_role(&terms.provider, 1)?;
            ensure!(
                Roles::<T>::get(&terms.verifier) == 2,
                Error::<T>::Unauthorized
            );
            ensure!(
                Roles::<T>::get(&terms.arbitrator) == 3,
                Error::<T>::Unauthorized
            );
            if let Some(parent) = terms.parent_unit {
                let p = Units::<T>::get(job, parent).ok_or(Error::<T>::Unknown)?;
                ensure!(p.state != State::Refunded, Error::<T>::InvalidState);
                ensure!(
                    parent != unit
                        && (terms.parent_receipt == H256::zero()
                            || p.receipt_hash == terms.parent_receipt)
                        && p.terms.provider != terms.provider
                        && terms.audit_scope != H256::zero()
                        && (terms.maturity != Maturity::SuccessOnly
                            || terms.arbitrate_by >= p.terms.arbitrate_by),
                    Error::<T>::InvalidTerms
                );
            }
            ensure!(
                terms.required_audits <= 16
                    && (terms.parent_unit.is_none() || terms.required_audits == 0),
                Error::<T>::InvalidTerms
            );
            if let Some(parent) = terms
                .parent_unit
                .filter(|_| terms.service == ServiceKind::Audit)
            {
                AuditChildren::<T>::try_mutate(job, parent, |children| -> DispatchResult {
                    for child in children.iter() {
                        let existing = Units::<T>::get(job, child).ok_or(Error::<T>::Unknown)?;
                        ensure!(
                            existing.terms.provider != terms.provider
                                || existing.terms.audit_scope != terms.audit_scope,
                            Error::<T>::Exists
                        );
                    }
                    children
                        .try_push(unit)
                        .map_err(|_| Error::<T>::InvalidTerms)?;
                    Ok(())
                })?;
            }
            Jobs::<T>::try_mutate(job, |j| -> DispatchResult {
                let j = j.as_mut().ok_or(Error::<T>::Unknown)?;
                ensure!(j.customer == who, Error::<T>::Unauthorized);
                ensure!(
                    !j.cancelled && !CommercialApproval::<T>::contains_key(job),
                    Error::<T>::InvalidState
                );
                j.available = j
                    .available
                    .checked_sub(terms.price)
                    .ok_or(Error::<T>::InsufficientBudget)?;
                j.locked = Self::add(j.locked, terms.price)?;
                Ok(())
            })?;
            JobUnits::<T>::try_mutate(job, |units| -> DispatchResult {
                units.try_push(unit).map_err(|_| Error::<T>::InvalidTerms)?;
                Ok(())
            })?;
            Units::<T>::insert(
                job,
                unit,
                Unit {
                    terms,
                    state: State::Offered,
                    receipt_hash: H256::zero(),
                    outcome: Outcome::Inconclusive,
                    challenge_until: Zero::zero(),
                    challenger: None,
                    verification_evidence: H256::zero(),
                    challenge_evidence: H256::zero(),
                    challenge_reason: 0,
                    arbitration_evidence: H256::zero(),
                    verifier_liability: T::ValidationLiability::get(),
                    arbitrator_liability: T::ValidationLiability::get(),
                },
            );
            Self::deposit_event(Event::Reserved { job, unit });
            Ok(())
        }
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(120_000_000, 64_000))]
        #[frame_support::transactional]
        pub fn accept(origin: OriginFor<T>, job: H256, unit: H256) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(
                !Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?.cancelled,
                Error::<T>::InvalidState
            );
            Units::<T>::try_mutate(job, unit, |u| -> DispatchResult {
                let u = u.as_mut().ok_or(Error::<T>::Unknown)?;
                ensure!(u.terms.provider == who, Error::<T>::Unauthorized);
                ensure!(u.state == State::Offered, Error::<T>::InvalidState);
                ensure!(
                    frame_system::Pallet::<T>::block_number() <= u.terms.submit_by,
                    Error::<T>::Deadline
                );
                if u.terms.required_audits > 0 {
                    let children = AuditChildren::<T>::get(job, unit);
                    let mut independent = sp_runtime::Vec::new();
                    for child in children {
                        let c = Units::<T>::get(job, child).ok_or(Error::<T>::Unknown)?;
                        if c.state == State::Reserved
                            && c.terms.submit_by >= u.terms.submit_by
                            && c.terms.verify_by >= u.terms.verify_by
                            && !independent.contains(&c.terms.provider)
                        {
                            independent.push(c.terms.provider.clone());
                        }
                    }
                    ensure!(
                        independent.len() >= u.terms.required_audits as usize,
                        Error::<T>::InvalidTerms
                    );
                }
                for (role, extra) in [(2u8, u.verifier_liability), (3u8, u.arbitrator_liability)] {
                    ensure!(
                        RoleApprovals::<T>::get(job, (unit, role))
                            == Some((u.terms.quote_hash, extra)),
                        Error::<T>::MissingRoleApproval
                    );
                }
                let liability = Self::add(Liabilities::<T>::get(&who), u.terms.liability)?;
                ensure!(
                    Bonds::<T>::get(&who) >= Self::coverage(liability)?,
                    Error::<T>::BondCoverage
                );
                ensure!(
                    u.verifier_liability > 0 && u.arbitrator_liability > 0,
                    Error::<T>::BondCoverage
                );
                for (account, extra) in [
                    (&u.terms.verifier, u.verifier_liability),
                    (&u.terms.arbitrator, u.arbitrator_liability),
                ] {
                    let total = Self::add(Liabilities::<T>::get(account), extra)?;
                    ensure!(
                        Bonds::<T>::get(account) >= Self::coverage(total)?,
                        Error::<T>::BondCoverage
                    );
                    Liabilities::<T>::insert(account, total);
                }
                Liabilities::<T>::insert(&who, liability);
                RoleApprovals::<T>::remove(job, (unit, 2u8));
                RoleApprovals::<T>::remove(job, (unit, 3u8));
                u.state = State::Reserved;
                Self::deposit_event(Event::Accepted { job, unit });
                Ok(())
            })
        }
        #[pallet::call_index(5)]
        #[pallet::weight(Weight::from_parts(110_000_000, 12_000))]
        #[frame_support::transactional]
        pub fn submit_receipt(
            origin: OriginFor<T>,
            receipt: Receipt,
            signature: sr25519::Signature,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let job = receipt.job_id;
            let unit = receipt.unit_id;
            let hash = H256::from(sp_io::hashing::blake2_256(&receipt.signing_payload()));
            Units::<T>::try_mutate(job, unit, |u| -> DispatchResult {
                let u = u.as_mut().ok_or(Error::<T>::Unknown)?;
                if u.receipt_hash == hash && hash != H256::zero() {
                    return Ok(());
                }
                ensure!(u.state == State::Reserved, Error::<T>::InvalidState);
                let t = &u.terms;
                if let Some(parent) = t.parent_unit {
                    let p = Units::<T>::get(job, parent).ok_or(Error::<T>::Unknown)?;
                    ensure!(
                        p.receipt_hash != H256::zero()
                            && (t.parent_receipt == H256::zero()
                                || t.parent_receipt == p.receipt_hash),
                        Error::<T>::BadReceipt
                    );
                }
                ensure!(receipt.usage_counter == 0, Error::<T>::BadReceipt);
                ensure!(
                    frame_system::Pallet::<T>::block_number() <= t.submit_by,
                    Error::<T>::Deadline
                );
                let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero());
                ensure!(
                    receipt.genesis_hash.as_bytes() == genesis.as_ref()
                        && receipt.reservation_id == Self::reservation_id(job, unit, t.generation)
                        && receipt.provider_key == t.signing_key
                        && receipt.generation == t.generation
                        && receipt.quote_hash == t.quote_hash
                        && receipt.image_digest == t.image_digest
                        && receipt.input_manifest_hash == t.input_manifest_hash
                        && receipt.charge_raw == t.price,
                    Error::<T>::BadReceipt
                );
                ensure!(
                    receipt.evidence_hash != H256::zero()
                        && receipt.output_manifest_hash != H256::zero(),
                    Error::<T>::MissingEvidence
                );
                ensure!(
                    sp_io::crypto::sr25519_verify(
                        &signature,
                        &receipt.signing_payload(),
                        &sr25519::Public::from_raw(t.signing_key)
                    ),
                    Error::<T>::BadSignature
                );
                Jobs::<T>::try_mutate(job, |j| -> DispatchResult {
                    let j = j.as_mut().ok_or(Error::<T>::Unknown)?;
                    j.locked = Self::sub(j.locked, t.price)?;
                    j.pending = Self::add(j.pending, t.price)?;
                    Ok(())
                })?;
                u.receipt_hash = hash;
                u.state = State::Pending;
                Self::deposit_event(Event::ReceiptSubmitted {
                    job,
                    unit,
                    receipt: hash,
                });
                Ok(())
            })
        }
        #[pallet::call_index(6)]
        #[pallet::weight(Weight::from_parts(50_000_000, 8_000))]
        pub fn verify(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            outcome: Outcome,
            evidence: H256,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Units::<T>::try_mutate(job, unit, |u| -> DispatchResult {
                let u = u.as_mut().ok_or(Error::<T>::Unknown)?;
                ensure!(who == u.terms.verifier, Error::<T>::Unauthorized);
                ensure!(u.state == State::Pending, Error::<T>::InvalidState);
                let now = frame_system::Pallet::<T>::block_number();
                ensure!(now <= u.terms.verify_by, Error::<T>::Deadline);
                ensure!(evidence != H256::zero(), Error::<T>::MissingEvidence);
                u.outcome = outcome;
                u.verification_evidence = evidence;
                u.challenge_until = now
                    .checked_add(&u.terms.challenge_period)
                    .ok_or(Error::<T>::Overflow)?;
                u.state = State::Verified;
                Self::deposit_event(Event::Verified { job, unit, outcome });
                Ok(())
            })
        }
        #[pallet::call_index(7)]
        #[pallet::weight(Weight::from_parts(70_000_000, 12_000))]
        #[frame_support::transactional]
        pub fn challenge(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            reason: u8,
            evidence: H256,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let customer = Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?.customer;
            Units::<T>::try_mutate(job, unit, |u| -> DispatchResult {
                let u = u.as_mut().ok_or(Error::<T>::Unknown)?;
                ensure!(
                    who == customer || who == u.terms.provider,
                    Error::<T>::Unauthorized
                );
                ensure!(
                    u.state == State::Verified && u.challenger.is_none(),
                    Error::<T>::InvalidState
                );
                ensure!(
                    frame_system::Pallet::<T>::block_number() <= u.challenge_until,
                    Error::<T>::Deadline
                );
                ensure!(
                    reason <= 2 && evidence != H256::zero(),
                    Error::<T>::MissingEvidence
                );
                Self::transfer(&who, &Self::dispute_account(), u.terms.challenge_deposit)?;
                u.challenger = Some(who);
                u.state = State::Disputed;
                u.challenge_evidence = evidence;
                u.challenge_reason = reason;
                Self::deposit_event(Event::Challenged { job, unit });
                Ok(())
            })
        }
        #[pallet::call_index(8)]
        #[pallet::weight(Weight::from_parts(80_000_000, 12_000))]
        #[frame_support::transactional]
        pub fn arbitrate(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            outcome: Outcome,
            evidence: H256,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            ensure!(who == u.terms.arbitrator, Error::<T>::Unauthorized);
            ensure!(u.state == State::Disputed, Error::<T>::InvalidState);
            ensure!(
                frame_system::Pallet::<T>::block_number() <= u.terms.arbitrate_by,
                Error::<T>::Deadline
            );
            ensure!(evidence != H256::zero(), Error::<T>::MissingEvidence);
            u.outcome = outcome;
            u.arbitration_evidence = evidence;
            Self::settle(job, &mut u, outcome == Outcome::Pass)?;
            Units::<T>::insert(job, unit, u);
            let pay = Units::<T>::get(job, unit).is_some_and(|u| u.state == State::Claimable);
            Self::deposit_event(Event::Settled { job, unit, pay });
            Ok(())
        }
        #[pallet::call_index(9)]
        #[pallet::weight(Weight::from_parts(80_000_000, 12_000))]
        #[frame_support::transactional]
        pub fn finalize(origin: OriginFor<T>, job: H256, unit: H256) -> DispatchResult {
            ensure_signed(origin)?;
            let mut u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            let now = frame_system::Pallet::<T>::block_number();
            match u.state {
                State::Offered | State::Reserved => {
                    ensure!(now > u.terms.submit_by, Error::<T>::Deadline)
                }
                State::Pending => ensure!(now > u.terms.verify_by, Error::<T>::Deadline),
                State::Verified => ensure!(now > u.challenge_until, Error::<T>::Deadline),
                State::Disputed => ensure!(now > u.terms.arbitrate_by, Error::<T>::Deadline),
                _ => return Err(Error::<T>::InvalidState.into()),
            };
            let pay = u.state == State::Verified && u.outcome == Outcome::Pass;
            Self::settle(job, &mut u, pay)?;
            let matured = u.state == State::Claimable;
            RoleApprovals::<T>::remove(job, (unit, 2u8));
            RoleApprovals::<T>::remove(job, (unit, 3u8));
            Units::<T>::insert(job, unit, u);
            Self::deposit_event(Event::Settled {
                job,
                unit,
                pay: matured,
            });
            Ok(())
        }
        #[pallet::call_index(10)]
        #[pallet::weight(Weight::from_parts(65_000_000, 10_000))]
        #[frame_support::transactional]
        pub fn claim(origin: OriginFor<T>, job: H256, unit: H256) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            ensure!(
                who == u.terms.beneficiary
                    || matches!(
                        u.terms.service,
                        ServiceKind::ProtocolFee | ServiceKind::ValidatorFee | ServiceKind::Risk
                    ),
                Error::<T>::Unauthorized
            );
            ensure!(u.state == State::Claimable, Error::<T>::InvalidState);
            let price = u.terms.price;
            Self::ensure_solvent()?;
            Jobs::<T>::try_mutate(job, |j| -> DispatchResult {
                let j = j.as_mut().ok_or(Error::<T>::Unknown)?;
                j.claimable = Self::sub(j.claimable, price)?;
                j.withdrawn = Self::add(j.withdrawn, price)?;
                Ok(())
            })?;
            EscrowObligation::<T>::try_mutate(|v| -> DispatchResult {
                *v = Self::sub(*v, price)?;
                Ok(())
            })?;
            u.state = State::Paid;
            if u.terms.service == ServiceKind::ProtocolFee {
                PaidProtocolRevenue::<T>::try_mutate(job, |v| -> DispatchResult {
                    *v = Self::add(*v, price)?;
                    Ok(())
                })?;
            }
            if matches!(
                u.terms.service,
                ServiceKind::ValidatorFee | ServiceKind::Risk
            ) {
                let kind = if u.terms.service == ServiceKind::ValidatorFee {
                    3u8
                } else {
                    4u8
                };
                PaidRoleRevenue::<T>::try_mutate(job, kind, |v| -> DispatchResult {
                    *v = Self::add(*v, price)?;
                    Ok(())
                })?;
            }
            let beneficiary = u.terms.beneficiary.clone();
            Units::<T>::insert(job, unit, u);
            Self::transfer(&Self::escrow_account(), &beneficiary, price)?;
            Self::deposit_event(Event::Claimed {
                job,
                unit,
                amount: price,
            });
            Ok(())
        }
        #[pallet::call_index(11)]
        #[pallet::weight(Weight::from_parts(60_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn refund(origin: OriginFor<T>, job: H256) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_solvent()?;
            let mut j = Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?;
            ensure!(who == j.customer, Error::<T>::Unauthorized);
            let amount = j.available;
            j.available = 0;
            j.refunded = Self::add(j.refunded, amount)?;
            EscrowObligation::<T>::try_mutate(|v| -> DispatchResult {
                *v = Self::sub(*v, amount)?;
                Ok(())
            })?;
            Jobs::<T>::insert(job, j);
            Self::transfer(&Self::escrow_account(), &who, amount)?;
            Self::deposit_event(Event::Refunded { job, amount });
            Ok(())
        }
        #[pallet::call_index(12)]
        #[pallet::weight(Weight::from_parts(25_000_000, 5_000))]
        pub fn cancel(origin: OriginFor<T>, job: H256) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Jobs::<T>::try_mutate(job, |j| -> DispatchResult {
                let j = j.as_mut().ok_or(Error::<T>::Unknown)?;
                ensure!(j.customer == who, Error::<T>::Unauthorized);
                j.cancelled = true;
                Self::deposit_event(Event::Cancelled { job });
                Ok(())
            })
        }
        #[pallet::call_index(13)]
        #[pallet::weight(Weight::from_parts(50_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn register_provider(
            origin: OriginFor<T>,
            signing_key: [u8; 32],
            beneficiary: T::AccountId,
            operator: H256,
            island: H256,
            proof: sr25519::Signature,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(
                !Providers::<T>::contains_key(&who) && !SigningKeys::<T>::contains_key(signing_key),
                Error::<T>::Exists
            );
            ensure!(
                operator != H256::zero()
                    && island != H256::zero()
                    && signing_key != [0; 32]
                    && !Self::is_sovereign_pot(&beneficiary),
                Error::<T>::InvalidTerms
            );
            let payload = Self::registration_payload(&who, &beneficiary, operator, island);
            ensure!(
                sp_io::crypto::sr25519_verify(
                    &proof,
                    &payload,
                    &sr25519::Public::from_raw(signing_key)
                ),
                Error::<T>::BadSignature
            );
            Self::lock_role(&who, 1)?;
            Providers::<T>::insert(&who, (signing_key, beneficiary, operator, island));
            SigningKeys::<T>::insert(signing_key, &who);
            Self::deposit_event(Event::ProviderRegistered { provider: who });
            Ok(())
        }
        /// Fund all quoted services atomically, before any provider can accept execution.
        #[pallet::call_index(14)]
        #[pallet::weight(
            Weight::from_parts(20_000_000, 4_000).saturating_add(
                Weight::from_parts(75_000_000, 16_000).saturating_mul(contracts.len() as u64)
            )
        )]
        #[frame_support::transactional]
        pub fn reserve_bundle(
            origin: OriginFor<T>,
            job: H256,
            contracts: ContractBundle<T>,
        ) -> DispatchResult {
            ensure!(!contracts.is_empty(), Error::<T>::InvalidTerms);
            for (unit, terms) in contracts {
                Self::reserve(origin.clone(), job, unit, terms)?;
            }
            Ok(())
        }
        /// Two contradictory, valid final output declarations prove equivocation.
        /// Compensation is capped by this contract's pre-locked native liability;
        /// duplicate messages, FAIL and INCONCLUSIVE never invoke this path.
        #[pallet::call_index(15)]
        #[pallet::weight(Weight::from_parts(250_000_000, 20_000))]
        #[frame_support::transactional]
        pub fn prove_equivocation(
            origin: OriginFor<T>,
            first: Receipt,
            first_signature: sr25519::Signature,
            second: Receipt,
            second_signature: sr25519::Signature,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let job = first.job_id;
            let unit = first.unit_id;
            let mut u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            ensure!(
                matches!(u.state, State::Pending | State::Verified | State::Disputed),
                Error::<T>::InvalidState
            );
            let proof_deadline = match u.state {
                State::Pending => u.terms.verify_by,
                State::Verified => u.challenge_until,
                State::Disputed => u.terms.arbitrate_by,
                _ => return Err(Error::<T>::InvalidState.into()),
            };
            ensure!(
                frame_system::Pallet::<T>::block_number() <= proof_deadline,
                Error::<T>::Deadline
            );
            ensure!(
                Self::matches_receipt(&first, job, unit, &u.terms)
                    && Self::matches_receipt(&second, job, unit, &u.terms)
                    && first.output_manifest_hash != second.output_manifest_hash,
                Error::<T>::BadReceipt
            );
            let key = sr25519::Public::from_raw(u.terms.signing_key);
            ensure!(
                sp_io::crypto::sr25519_verify(&first_signature, &first.signing_payload(), &key)
                    && sp_io::crypto::sr25519_verify(
                        &second_signature,
                        &second.signing_payload(),
                        &key
                    ),
                Error::<T>::BadSignature
            );
            let first_hash = H256::from(sp_io::hashing::blake2_256(&first.signing_payload()));
            let second_hash = H256::from(sp_io::hashing::blake2_256(&second.signing_payload()));
            ensure!(
                u.receipt_hash == first_hash || u.receipt_hash == second_hash,
                Error::<T>::BadReceipt
            );
            let customer = Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?.customer;
            let amount = u.terms.liability;
            Self::settle(job, &mut u, false)?;
            Bonds::<T>::try_mutate(&u.terms.provider, |v| -> DispatchResult {
                *v = Self::sub(*v, amount)?;
                Ok(())
            })?;
            Self::transfer(&Self::bond_account(), &customer, amount)?;
            u.outcome = Outcome::Fail;
            u.arbitration_evidence = H256::from(sp_io::hashing::blake2_256(
                &(first_hash, second_hash).encode(),
            ));
            Units::<T>::insert(job, unit, u);
            Self::deposit_event(Event::EquivocationProven {
                job,
                unit,
                compensation: amount,
            });
            Ok(())
        }
        #[pallet::call_index(16)]
        #[pallet::weight(Weight::from_parts(20_000_000, 4_000))]
        pub fn pause_admission(
            origin: OriginFor<T>,
            duration: BlockNumberFor<T>,
        ) -> DispatchResult {
            T::EmergencyOrigin::ensure_origin(origin)?;
            ensure!(
                !duration.is_zero() && duration <= T::MaxPause::get(),
                Error::<T>::InvalidTerms
            );
            let now = frame_system::Pallet::<T>::block_number();
            let old = PauseUntil::<T>::get();
            ensure!(old < now, Error::<T>::InvalidState);
            let until = now.checked_add(&duration).ok_or(Error::<T>::Overflow)?;
            PauseUntil::<T>::put(until);
            Self::deposit_event(Event::AdmissionPaused { until });
            Ok(())
        }
        #[pallet::call_index(17)]
        #[pallet::weight(Weight::from_parts(20_000_000, 4_000))]
        pub fn register_role(origin: OriginFor<T>, role: u8) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            ensure!(role == 2 || role == 3, Error::<T>::InvalidTerms);
            Self::lock_role(&who, role)
        }
        /// Explicit immutable provenance; commercial status still needs independent V0 review.
        #[pallet::call_index(18)]
        #[pallet::weight(Weight::from_parts(65_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn create_job_with_policy(
            origin: OriginFor<T>,
            job: H256,
            spec_hash: H256,
            budget: u128,
            protocol_funded: bool,
            test_job: bool,
        ) -> DispatchResult {
            ensure!(
                !protocol_funded || T::RewardsActive::get(),
                Error::<T>::RewardsHalted
            );
            Self::create_job(origin, job, spec_hash, budget)?;
            Jobs::<T>::mutate(job, |j| {
                if let Some(j) = j {
                    j.protocol_funded = protocol_funded;
                    j.test_job = test_job;
                }
            });
            Ok(())
        }
        /// Review is an explicit V0 trust boundary, never an automatically inferred customer identity.
        #[pallet::call_index(19)]
        #[pallet::weight(Weight::from_parts(300_000_000, 100_000))]
        pub fn attest_commercial(
            origin: OriginFor<T>,
            job: H256,
            review_evidence: H256,
        ) -> DispatchResult {
            T::EmergencyOrigin::ensure_origin(origin)?;
            ensure!(
                review_evidence != H256::zero() && !CommercialApproval::<T>::contains_key(job),
                Error::<T>::MissingEvidence
            );
            let j = Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?;
            ensure!(
                !j.protocol_funded
                    && !j.test_job
                    && !j.cancelled
                    && PaidProtocolRevenue::<T>::get(job) > 0,
                Error::<T>::InvalidTerms
            );
            ensure!(
                j.available == 0 && j.locked == 0 && j.pending == 0 && j.claimable == 0,
                Error::<T>::InvalidState
            );
            let mut compute = false;
            for id in JobUnits::<T>::get(job) {
                let u = Units::<T>::get(job, id).ok_or(Error::<T>::Unknown)?;
                ensure!(
                    matches!(u.state, State::Paid | State::Refunded),
                    Error::<T>::InvalidState
                );
                if u.terms.service == ServiceKind::Compute {
                    ensure!(u.state == State::Paid, Error::<T>::InvalidState);
                    compute = true;
                }
            }
            ensure!(compute, Error::<T>::InvalidState);
            CommercialApproval::<T>::insert(job, review_evidence);
            Self::deposit_event(Event::CommercialAttested {
                job,
                evidence: review_evidence,
            });
            Ok(())
        }
        /// Signed per-contract role consent; never inferred from registration.
        #[pallet::call_index(20)]
        #[pallet::weight(Weight::from_parts(40_000_000, 8_000))]
        pub fn approve_role_contract(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            role: u8,
            quote_hash: H256,
            liability: u128,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::ensure_admission()?;
            let u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            Self::check_role_consent(&who, &u, role, quote_hash, liability)?;
            ensure!(
                !Jobs::<T>::get(job).ok_or(Error::<T>::Unknown)?.cancelled,
                Error::<T>::InvalidState
            );
            ensure!(
                frame_system::Pallet::<T>::block_number() <= u.terms.submit_by,
                Error::<T>::Deadline
            );
            RoleApprovals::<T>::insert(job, (unit, role), (quote_hash, liability));
            Self::deposit_event(Event::RoleContractApproved {
                job,
                unit,
                role,
                quote_hash,
                liability,
            });
            Ok(())
        }
        /// Consent can be revoked before acceptance, including during a pause.
        #[pallet::call_index(21)]
        #[pallet::weight(Weight::from_parts(35_000_000, 8_000))]
        pub fn withdraw_role_contract(
            origin: OriginFor<T>,
            job: H256,
            unit: H256,
            role: u8,
            quote_hash: H256,
            liability: u128,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let u = Units::<T>::get(job, unit).ok_or(Error::<T>::Unknown)?;
            Self::check_role_consent(&who, &u, role, quote_hash, liability)?;
            ensure!(
                RoleApprovals::<T>::get(job, (unit, role)) == Some((quote_hash, liability)),
                Error::<T>::MissingRoleApproval
            );
            RoleApprovals::<T>::remove(job, (unit, role));
            Self::deposit_event(Event::RoleContractWithdrawn {
                job,
                unit,
                role,
                quote_hash,
                liability,
            });
            Ok(())
        }
    }
    impl<T: Config> Pallet<T> {
        fn check_role_consent(
            who: &T::AccountId,
            u: &Unit<T::AccountId, BlockNumberFor<T>>,
            role: u8,
            quote_hash: H256,
            liability: u128,
        ) -> DispatchResult {
            ensure!(u.state == State::Offered, Error::<T>::InvalidState);
            let (expected, amount) = match role {
                2 => (&u.terms.verifier, u.verifier_liability),
                3 => (&u.terms.arbitrator, u.arbitrator_liability),
                _ => return Err(Error::<T>::InvalidTerms.into()),
            };
            ensure!(
                who == expected && Roles::<T>::get(who) == role,
                Error::<T>::Unauthorized
            );
            ensure!(
                quote_hash == u.terms.quote_hash && liability == amount,
                Error::<T>::QuoteMismatch
            );
            Ok(())
        }
        fn ensure_admission() -> DispatchResult {
            ensure!(
                T::Enable::get()
                    && Enabled::<T>::get()
                    && frame_system::Pallet::<T>::block_number() > PauseUntil::<T>::get(),
                Error::<T>::Disabled
            );
            Ok(())
        }
        fn matches_receipt(
            r: &Receipt,
            job: H256,
            unit: H256,
            t: &Contract<T::AccountId, BlockNumberFor<T>>,
        ) -> bool {
            let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero());
            r.genesis_hash.as_bytes() == genesis.as_ref()
                && r.job_id == job
                && r.unit_id == unit
                && r.reservation_id == Self::reservation_id(job, unit, t.generation)
                && r.provider_key == t.signing_key
                && r.generation == t.generation
                && r.quote_hash == t.quote_hash
                && r.image_digest == t.image_digest
                && r.input_manifest_hash == t.input_manifest_hash
                && r.charge_raw == t.price
                && r.usage_counter == 0
                && r.output_manifest_hash != H256::zero()
                && r.evidence_hash != H256::zero()
        }
        pub fn quote_hash(
            job: H256,
            unit: H256,
            terms: &Contract<T::AccountId, BlockNumberFor<T>>,
        ) -> H256 {
            let mut snapshot = terms.clone();
            snapshot.quote_hash = H256::zero();
            let mut bytes = b"FLCHAIN_COMPUTE_QUOTE_V1".to_vec();
            bytes.extend(
                (
                    frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero()),
                    job,
                    unit,
                    snapshot,
                )
                    .encode(),
            );
            H256::from(sp_io::hashing::blake2_256(&bytes))
        }
        pub fn revenue_account() -> T::AccountId {
            T::RevenueAccount::get()
        }
        /// Eligible native fees are physically paid, irreversible and commercially attested.
        pub fn eligible_net_fee(job: H256) -> Option<u128> {
            let j = Jobs::<T>::get(job)?;
            if j.protocol_funded || j.test_job || !CommercialApproval::<T>::contains_key(job) {
                return None;
            }
            Some(PaidProtocolRevenue::<T>::get(job))
        }
        pub fn registration_payload(
            provider: &T::AccountId,
            beneficiary: &T::AccountId,
            operator: H256,
            island: H256,
        ) -> sp_runtime::Vec<u8> {
            let mut payload = b"FLCHAIN_COMPUTE_PROVIDER_V1".to_vec();
            payload.extend(
                (
                    frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::zero()),
                    provider,
                    beneficiary,
                    operator,
                    island,
                )
                    .encode(),
            );
            payload
        }
        pub fn escrow_account() -> T::AccountId {
            T::EscrowId::get().into_account_truncating()
        }
        pub fn bond_account() -> T::AccountId {
            T::BondId::get().into_account_truncating()
        }
        pub fn dispute_account() -> T::AccountId {
            T::DisputeId::get().into_account_truncating()
        }
        fn is_sovereign_pot(who: &T::AccountId) -> bool {
            who == &Self::escrow_account()
                || who == &Self::bond_account()
                || who == &Self::dispute_account()
        }
        pub fn reservation_id(job: H256, unit: H256, generation: u32) -> H256 {
            H256::from(sp_io::hashing::blake2_256(
                &(job, unit, generation).encode(),
            ))
        }
        fn lock_role(who: &T::AccountId, role: u8) -> DispatchResult {
            let old = Roles::<T>::get(who);
            ensure!(old == 0 || old == role, Error::<T>::InvalidTerms);
            Roles::<T>::insert(who, role);
            Ok(())
        }
        fn add(a: u128, b: u128) -> Result<u128, DispatchError> {
            a.checked_add(b).ok_or(Error::<T>::Overflow.into())
        }
        fn sub(a: u128, b: u128) -> Result<u128, DispatchError> {
            a.checked_sub(b).ok_or(Error::<T>::Insolvent.into())
        }
        fn coverage(v: u128) -> Result<u128, DispatchError> {
            // 1 + Gamma is required because Permill cannot encode 1.25.
            let extra = T::Gamma::get().mul_ceil(v);
            Self::add(v, extra)
        }
        fn transfer(from: &T::AccountId, to: &T::AccountId, amount: u128) -> DispatchResult {
            if amount == 0 {
                return Ok(());
            }
            ensure!(from != to, Error::<T>::InvalidTerms);
            let pot = from == &Self::revenue_account()
                || from == &Self::escrow_account()
                || from == &Self::bond_account()
                || from == &Self::dispute_account();
            let requirement = if pot && T::Currency::free_balance(from) > amount {
                ExistenceRequirement::KeepAlive
            } else {
                ExistenceRequirement::AllowDeath
            };
            T::Currency::transfer(from, to, amount, requirement)
        }
        fn ensure_solvent() -> DispatchResult {
            ensure!(
                T::Currency::free_balance(&Self::escrow_account()) >= EscrowObligation::<T>::get(),
                Error::<T>::Insolvent
            );
            Ok(())
        }
        fn settle(
            job: H256,
            u: &mut Unit<T::AccountId, BlockNumberFor<T>>,
            pay: bool,
        ) -> DispatchResult {
            if pay
                && u.terms.maturity == Maturity::SuccessOnly
                && let Some(parent) = u.terms.parent_unit
            {
                let p = Units::<T>::get(job, parent).ok_or(Error::<T>::Unknown)?;
                ensure!(
                    matches!(p.state, State::Claimable | State::Paid | State::Refunded),
                    Error::<T>::InvalidState
                );
                if p.state == State::Refunded {
                    return Self::settle(job, u, false);
                }
            }
            let offered = u.state == State::Offered;
            let locked = offered || u.state == State::Reserved;
            let price = u.terms.price;
            Jobs::<T>::try_mutate(job, |j| -> DispatchResult {
                let j = j.as_mut().ok_or(Error::<T>::Unknown)?;
                if locked {
                    j.locked = Self::sub(j.locked, price)?
                } else {
                    j.pending = Self::sub(j.pending, price)?
                }
                if pay {
                    j.claimable = Self::add(j.claimable, price)?
                } else {
                    j.available = Self::add(j.available, price)?
                }
                Ok(())
            })?;
            if !offered {
                Liabilities::<T>::try_mutate(&u.terms.provider, |v| -> DispatchResult {
                    *v = Self::sub(*v, u.terms.liability)?;
                    Ok(())
                })?;
            }
            if !offered {
                for (account, extra) in [
                    (&u.terms.verifier, u.verifier_liability),
                    (&u.terms.arbitrator, u.arbitrator_liability),
                ] {
                    Liabilities::<T>::try_mutate(account, |v| -> DispatchResult {
                        *v = Self::sub(*v, extra)?;
                        Ok(())
                    })?;
                }
            }
            if let Some(challenger) = &u.challenger {
                Self::transfer(
                    &Self::dispute_account(),
                    challenger,
                    u.terms.challenge_deposit,
                )?;
            }
            u.state = if pay {
                State::Claimable
            } else {
                State::Refunded
            };
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests;
