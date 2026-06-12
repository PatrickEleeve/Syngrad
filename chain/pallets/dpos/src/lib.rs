#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod election;
mod rotation;

#[cfg(test)]
mod tests;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

pub use election::elect_delegates;
pub use pallet::*;
pub use rotation::delegate_for_slot;

/// Trait for cross-pallet epoch change notifications.
///
/// Pallets that need to react to epoch transitions implement this trait
/// and are registered in the DPoS pallet's `Config::EpochObservers`.
pub trait EpochObserver {
    fn on_new_epoch(epoch: u32);
}

impl EpochObserver for () {
    fn on_new_epoch(_epoch: u32) {}
}

/// Tuple implementation so multiple pallets can observe epoch changes.
/// Usage: `type EpochObservers = (TaskRegistry, Rewards);`
impl<A: EpochObserver, B: EpochObserver> EpochObserver for (A, B) {
    fn on_new_epoch(epoch: u32) {
        A::on_new_epoch(epoch);
        B::on_new_epoch(epoch);
    }
}

impl<A: EpochObserver, B: EpochObserver, C: EpochObserver> EpochObserver for (A, B, C) {
    fn on_new_epoch(epoch: u32) {
        A::on_new_epoch(epoch);
        B::on_new_epoch(epoch);
        C::on_new_epoch(epoch);
    }
}

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct DelegateCandidate<AccountId> {
    pub delegate_id: AccountId,
    pub stake: u128,
    pub reputation: u32,
}

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct Delegation<AccountId> {
    pub delegate_id: AccountId,
    pub amount: u128,
}

#[frame_support::pallet]
pub mod pallet {
    use alloc::vec::Vec;

    use frame_support::{
        BoundedVec, pallet_prelude::*, traits::ReservableCurrency, weights::Weight,
    };
    use frame_system::pallet_prelude::*;

    use super::{DelegateCandidate, Delegation, EpochObserver, elect_delegates};

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxCandidates: Get<u32>;

        #[pallet::constant]
        type MaxActiveDelegates: Get<u32>;

        /// Minimum self-bond required for a delegate candidate.
        #[pallet::constant]
        type MinCandidateStake: Get<u128>;

        /// Number of blocks per epoch. Default 200 (~10 min at 3s blocks).
        #[pallet::constant]
        type BlocksPerEpoch: Get<u32>;

        /// Tuple of pallets that observe epoch transitions.
        type EpochObservers: EpochObserver;

        /// Currency used to lock candidate bonds and delegated stake.
        type StakeCurrency: ReservableCurrency<Self::AccountId, Balance = u128>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn candidates)]
    pub type Candidates<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, DelegateCandidate<T::AccountId>>;

    #[pallet::storage]
    #[pallet::getter(fn candidate_count)]
    pub type CandidateCount<T: Config> = StorageValue<_, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn active_delegates)]
    pub type ActiveDelegates<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxActiveDelegates>, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn delegation_of)]
    pub type Delegations<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, Delegation<T::AccountId>>;

    #[pallet::storage]
    #[pallet::getter(fn delegated_stake)]
    pub type DelegatedStake<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn election_round)]
    pub type ElectionRound<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// The current epoch number, starting at 0.
    #[pallet::storage]
    #[pallet::getter(fn current_epoch)]
    pub type CurrentEpoch<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// The block number at which the current epoch started.
    #[pallet::storage]
    #[pallet::getter(fn epoch_start_block)]
    pub type EpochStartBlock<T: Config> = StorageValue<_, BlockNumberFor<T>, ValueQuery>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        CandidateRegistered {
            account: T::AccountId,
            stake: u128,
            reputation: u32,
        },
        CandidateRemoved {
            account: T::AccountId,
        },
        Delegated {
            delegator: T::AccountId,
            delegate: T::AccountId,
            amount: u128,
        },
        Undelegated {
            delegator: T::AccountId,
            delegate: T::AccountId,
            amount: u128,
        },
        ElectionExecuted {
            round: u32,
            delegate_count: u32,
        },
        EpochChanged {
            epoch: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TooManyCandidates,
        NoCandidates,
        CandidateNotFound,
        DelegationNotFound,
        SelfDelegationNotAllowed,
        TargetNotCandidate,
        DelegateIdMismatch,
        SelfReportedReputation,
        CandidateStakeTooLow,
        ZeroDelegation,
        InsufficientStake,
        StakeReleaseFailed,
    }

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        pub candidates: Vec<DelegateCandidate<T::AccountId>>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                candidates: Vec::new(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            assert!(
                self.candidates.len() <= T::MaxCandidates::get() as usize,
                "too many DPoS genesis candidates configured"
            );

            for candidate in &self.candidates {
                assert!(
                    candidate.stake >= T::MinCandidateStake::get(),
                    "DPoS genesis candidate stake is below MinCandidateStake"
                );
                assert!(
                    T::StakeCurrency::reserve(&candidate.delegate_id, candidate.stake).is_ok(),
                    "DPoS genesis candidate lacks enough balance to reserve configured stake"
                );
                Candidates::<T>::insert(&candidate.delegate_id, candidate.clone());
            }
            CandidateCount::<T>::put(self.candidates.len() as u32);

            if self.candidates.is_empty() {
                return;
            }

            let delegate_ids = elect_delegates(
                &Pallet::<T>::effective_candidates(),
                T::MaxActiveDelegates::get() as usize,
            )
            .into_iter()
            .map(|candidate| candidate.delegate_id)
            .collect::<Vec<_>>();

            let active =
                BoundedVec::<T::AccountId, T::MaxActiveDelegates>::truncate_from(delegate_ids);
            ActiveDelegates::<T>::put(active);
            ElectionRound::<T>::put(1);
        }
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_initialize(n: BlockNumberFor<T>) -> Weight {
            let epoch_start = EpochStartBlock::<T>::get();
            let blocks_per_epoch: BlockNumberFor<T> = T::BlocksPerEpoch::get().into();

            // Check if the current block crosses the epoch boundary.
            if blocks_per_epoch > 0u32.into() && n >= epoch_start + blocks_per_epoch {
                let new_epoch = CurrentEpoch::<T>::get().saturating_add(1);
                CurrentEpoch::<T>::put(new_epoch);
                EpochStartBlock::<T>::put(n);

                // Run election if there are candidates.
                let candidates = Self::effective_candidates();
                if !candidates.is_empty() {
                    let delegate_ids =
                        elect_delegates(&candidates, T::MaxActiveDelegates::get() as usize)
                            .into_iter()
                            .map(|c| c.delegate_id)
                            .collect::<Vec<_>>();

                    let delegate_count = delegate_ids.len() as u32;
                    let active = BoundedVec::<T::AccountId, T::MaxActiveDelegates>::truncate_from(
                        delegate_ids,
                    );
                    ActiveDelegates::<T>::put(active);

                    let round = ElectionRound::<T>::get().saturating_add(1);
                    ElectionRound::<T>::put(round);
                    Self::deposit_event(Event::ElectionExecuted {
                        round,
                        delegate_count,
                    });
                }

                // Notify all registered epoch observers.
                T::EpochObservers::on_new_epoch(new_epoch);

                Self::deposit_event(Event::EpochChanged { epoch: new_epoch });

                // Weight that actually scales with the epoch-boundary work:
                // `effective_candidates` iterates up to MaxCandidates entries
                // (+ a delegated-stake read each), the election sorts them,
                // ActiveDelegates is rewritten, and the registered epoch
                // observers run. The fixed +8 reads/writes leave headroom for
                // the observer callbacks (difficulty adjust, task auto-assign).
                // NOTE: the observer callbacks are not separately benchmarked;
                // this is a deliberately conservative upper bound.
                let candidates = T::MaxCandidates::get() as u64;
                let delegates = T::MaxActiveDelegates::get() as u64;
                let reads = candidates
                    .saturating_mul(2)
                    .saturating_add(delegates)
                    .saturating_add(8);
                let writes = delegates.saturating_add(8);
                T::DbWeight::get()
                    .reads_writes(reads, writes)
                    .saturating_add(Weight::from_parts(candidates.saturating_mul(10_000), 0))
            } else {
                // No epoch transition this block: one storage read (EpochStartBlock).
                T::DbWeight::get().reads(1)
            }
        }
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(100_000_000, 0))]
        pub fn register_candidate(
            origin: OriginFor<T>,
            delegate_id: T::AccountId,
            stake: u128,
            reputation: u32,
        ) -> DispatchResult {
            let maybe_signer = frame_system::ensure_signed_or_root(origin)?;
            if let Some(ref signer) = maybe_signer {
                ensure!(signer == &delegate_id, Error::<T>::DelegateIdMismatch);
                ensure!(reputation == 0, Error::<T>::SelfReportedReputation);
            }
            ensure!(
                stake >= T::MinCandidateStake::get(),
                Error::<T>::CandidateStakeTooLow
            );

            let who = delegate_id;
            let existing = Candidates::<T>::get(&who);
            let is_new = !Candidates::<T>::contains_key(&who);
            if is_new {
                let candidate_count = CandidateCount::<T>::get();
                ensure!(
                    candidate_count < T::MaxCandidates::get(),
                    Error::<T>::TooManyCandidates
                );
                CandidateCount::<T>::put(candidate_count.saturating_add(1));
            }

            let old_stake = existing.as_ref().map_or(0, |candidate| candidate.stake);
            if stake > old_stake {
                Self::lock_stake(&who, stake - old_stake)?;
            } else if stake < old_stake {
                Self::release_stake(&who, old_stake - stake)?;
            }

            Candidates::<T>::insert(
                &who,
                DelegateCandidate {
                    delegate_id: who.clone(),
                    stake,
                    reputation,
                },
            );

            Self::deposit_event(Event::CandidateRegistered {
                account: who.clone(),
                stake,
                reputation,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn unregister_candidate(
            origin: OriginFor<T>,
            delegate_id: T::AccountId,
        ) -> DispatchResult {
            let maybe_signer = frame_system::ensure_signed_or_root(origin)?;
            if let Some(ref signer) = maybe_signer {
                ensure!(signer == &delegate_id, Error::<T>::DelegateIdMismatch);
            }

            let who = delegate_id;
            let candidate = Candidates::<T>::take(&who).ok_or(Error::<T>::CandidateNotFound)?;
            Self::release_stake(&who, candidate.stake)?;
            CandidateCount::<T>::mutate(|count| *count = count.saturating_sub(1));

            Self::deposit_event(Event::CandidateRemoved { account: who });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(500_000_000, 0))]
        pub fn run_election(origin: OriginFor<T>) -> DispatchResult {
            ensure_root(origin)?;

            let candidates = Self::effective_candidates();
            ensure!(!candidates.is_empty(), Error::<T>::NoCandidates);

            let delegate_ids = elect_delegates(&candidates, T::MaxActiveDelegates::get() as usize)
                .into_iter()
                .map(|candidate| candidate.delegate_id)
                .collect::<Vec<_>>();

            let delegate_count = delegate_ids.len() as u32;
            let active =
                BoundedVec::<T::AccountId, T::MaxActiveDelegates>::truncate_from(delegate_ids);
            ActiveDelegates::<T>::put(active);

            let round = ElectionRound::<T>::get().saturating_add(1);
            ElectionRound::<T>::put(round);
            Self::deposit_event(Event::ElectionExecuted {
                round,
                delegate_count,
            });
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(100_000_000, 0))]
        pub fn delegate(
            origin: OriginFor<T>,
            delegate: T::AccountId,
            amount: u128,
        ) -> DispatchResult {
            let delegator = ensure_signed(origin)?;
            ensure!(delegator != delegate, Error::<T>::SelfDelegationNotAllowed);
            ensure!(amount > 0, Error::<T>::ZeroDelegation);
            ensure!(
                Candidates::<T>::contains_key(&delegate),
                Error::<T>::TargetNotCandidate
            );

            let existing = Delegations::<T>::get(&delegator);
            let existing_amount = existing.as_ref().map_or(0, |delegation| delegation.amount);

            if amount > existing_amount {
                Self::lock_stake(&delegator, amount - existing_amount)?;
            } else if amount < existing_amount {
                Self::release_stake(&delegator, existing_amount - amount)?;
            }

            if let Some(existing) = existing {
                DelegatedStake::<T>::mutate(&existing.delegate_id, |total| {
                    *total = total.saturating_sub(existing.amount);
                });
            }

            DelegatedStake::<T>::mutate(&delegate, |total| {
                *total = total.saturating_add(amount);
            });
            Delegations::<T>::insert(
                &delegator,
                Delegation {
                    delegate_id: delegate.clone(),
                    amount,
                },
            );

            Self::deposit_event(Event::Delegated {
                delegator,
                delegate,
                amount,
            });
            Ok(())
        }

        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn undelegate(origin: OriginFor<T>) -> DispatchResult {
            let delegator = ensure_signed(origin)?;
            let delegation =
                Delegations::<T>::get(&delegator).ok_or(Error::<T>::DelegationNotFound)?;

            Self::release_stake(&delegator, delegation.amount)?;
            Delegations::<T>::remove(&delegator);

            DelegatedStake::<T>::mutate(&delegation.delegate_id, |total| {
                *total = total.saturating_sub(delegation.amount);
            });

            Self::deposit_event(Event::Undelegated {
                delegator,
                delegate: delegation.delegate_id,
                amount: delegation.amount,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        pub fn delegate_for_slot(slot: u64) -> Option<T::AccountId> {
            super::delegate_for_slot(ActiveDelegates::<T>::get().as_slice(), slot)
        }

        fn effective_candidates() -> Vec<DelegateCandidate<T::AccountId>> {
            Candidates::<T>::iter_values()
                .map(|candidate| DelegateCandidate {
                    stake: candidate
                        .stake
                        .saturating_add(DelegatedStake::<T>::get(&candidate.delegate_id)),
                    ..candidate
                })
                .collect()
        }

        fn lock_stake(account: &T::AccountId, amount: u128) -> DispatchResult {
            T::StakeCurrency::reserve(account, amount)
                .map_err(|_| Error::<T>::InsufficientStake.into())
        }

        fn release_stake(account: &T::AccountId, amount: u128) -> DispatchResult {
            let unreleased = T::StakeCurrency::unreserve(account, amount);
            ensure!(unreleased == 0, Error::<T>::StakeReleaseFailed);
            Ok(())
        }
    }
}
