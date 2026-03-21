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
)]
pub struct DelegateCandidate<AccountId> {
    pub delegate_id: AccountId,
    pub stake: u128,
    pub reputation: u32,
}

#[frame_support::pallet]
pub mod pallet {
    use alloc::vec::Vec;

    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;

    use super::{DelegateCandidate, elect_delegates};

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxCandidates: Get<u32>;

        #[pallet::constant]
        type MaxActiveDelegates: Get<u32>;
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
    #[pallet::getter(fn election_round)]
    pub type ElectionRound<T: Config> = StorageValue<_, u32, ValueQuery>;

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
        ElectionExecuted {
            round: u32,
            delegate_count: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TooManyCandidates,
        NoCandidates,
        CandidateNotFound,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn register_candidate(
            origin: OriginFor<T>,
            stake: u128,
            reputation: u32,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let is_new = !Candidates::<T>::contains_key(&who);
            if is_new {
                let candidate_count = CandidateCount::<T>::get();
                ensure!(
                    candidate_count < T::MaxCandidates::get(),
                    Error::<T>::TooManyCandidates
                );
                CandidateCount::<T>::put(candidate_count.saturating_add(1));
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
                account: who,
                stake,
                reputation,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(5_000, 0))]
        pub fn unregister_candidate(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(
                Candidates::<T>::take(&who).is_some(),
                Error::<T>::CandidateNotFound
            );
            CandidateCount::<T>::mutate(|count| *count = count.saturating_sub(1));

            Self::deposit_event(Event::CandidateRemoved { account: who });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn run_election(origin: OriginFor<T>) -> DispatchResult {
            ensure_root(origin)?;

            let candidates: Vec<_> = Candidates::<T>::iter_values().collect();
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
    }

    impl<T: Config> Pallet<T> {
        pub fn delegate_for_slot(slot: u64) -> Option<T::AccountId> {
            super::delegate_for_slot(ActiveDelegates::<T>::get().as_slice(), slot)
        }
    }
}
