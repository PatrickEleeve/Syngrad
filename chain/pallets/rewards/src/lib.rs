#![cfg_attr(not(feature = "std"), no_std)]

mod reputation;
mod shapley;
mod slashing;

#[cfg(test)]
mod tests;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

pub use pallet::*;
pub use reputation::{DEFAULT_REPUTATION, MAX_REPUTATION, update_reputation};
pub use shapley::{ContributionScore, approximate_shapley_weights};
pub use slashing::{SlashOutcome, SlashReason, apply_slash};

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
pub struct RewardRecipient<AccountId> {
    pub account: AccountId,
    pub amount: u128,
    pub contribution_score: u32,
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
)]
pub struct ReputationUpdate<AccountId> {
    pub account: AccountId,
    pub contribution_score: u32,
    pub slashed: bool,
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
)]
pub struct SlashRecord {
    pub reason: SlashReason,
    pub amount: u128,
    pub applied_bps: u16,
    pub epoch: u32,
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;

    use super::{
        DEFAULT_REPUTATION, MAX_REPUTATION, ReputationUpdate, RewardRecipient, SlashReason,
        SlashRecord, apply_slash, update_reputation,
    };

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxRewardRecipients: Get<u32>;

        #[pallet::constant]
        type MaxSlashHistory: Get<u32>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn reward_balances)]
    pub type RewardBalances<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u128, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn reputation_scores)]
    pub type ReputationScores<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn slash_count)]
    pub type SlashCount<T: Config> = StorageMap<_, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

    #[pallet::storage]
    #[pallet::getter(fn slash_history)]
    pub type SlashHistory<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<SlashRecord, T::MaxSlashHistory>,
        ValueQuery,
    >;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        RewardFunded {
            account: T::AccountId,
            amount: u128,
        },
        RewardDistributed {
            account: T::AccountId,
            amount: u128,
            reputation: u32,
        },
        ReputationUpdated {
            account: T::AccountId,
            reputation: u32,
        },
        AccountSlashed {
            account: T::AccountId,
            amount: u128,
            applied_bps: u16,
            reason: SlashReason,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TooManyRecipients,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn fund_account(origin: OriginFor<T>, amount: u128) -> DispatchResult {
            let who = ensure_signed(origin)?;
            RewardBalances::<T>::mutate(&who, |balance| *balance = balance.saturating_add(amount));
            if ReputationScores::<T>::get(&who) == 0 {
                ReputationScores::<T>::insert(&who, DEFAULT_REPUTATION);
            }
            Self::deposit_event(Event::RewardFunded {
                account: who,
                amount,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(25_000, 0))]
        pub fn distribute_rewards(
            origin: OriginFor<T>,
            recipients: BoundedVec<RewardRecipient<T::AccountId>, T::MaxRewardRecipients>,
        ) -> DispatchResult {
            ensure_root(origin)?;

            for recipient in recipients.into_iter() {
                RewardBalances::<T>::mutate(&recipient.account, |balance| {
                    *balance = balance.saturating_add(recipient.amount)
                });
                let current = Self::reputation_scores(&recipient.account).max(DEFAULT_REPUTATION);
                let updated = update_reputation(current, recipient.contribution_score, false);
                ReputationScores::<T>::insert(&recipient.account, updated.min(MAX_REPUTATION));
                Self::deposit_event(Event::RewardDistributed {
                    account: recipient.account,
                    amount: recipient.amount,
                    reputation: updated,
                });
            }
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(25_000, 0))]
        pub fn apply_epoch_reputation(
            origin: OriginFor<T>,
            updates: BoundedVec<ReputationUpdate<T::AccountId>, T::MaxRewardRecipients>,
        ) -> DispatchResult {
            ensure_root(origin)?;

            for update in updates.into_iter() {
                let current = Self::reputation_scores(&update.account).max(DEFAULT_REPUTATION);
                let next = update_reputation(current, update.contribution_score, update.slashed)
                    .min(MAX_REPUTATION);
                ReputationScores::<T>::insert(&update.account, next);
                Self::deposit_event(Event::ReputationUpdated {
                    account: update.account,
                    reputation: next,
                });
            }
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(30_000, 0))]
        pub fn slash_account(
            origin: OriginFor<T>,
            account: T::AccountId,
            reason: SlashReason,
            epoch: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;

            let prior_offences = Self::slash_count(&account);
            let current_balance = Self::reward_balances(&account);
            let outcome = apply_slash(current_balance, &reason, prior_offences);
            RewardBalances::<T>::insert(&account, outcome.remaining_balance);
            SlashCount::<T>::insert(&account, prior_offences.saturating_add(1));

            let current_reputation = Self::reputation_scores(&account).max(DEFAULT_REPUTATION);
            let updated_reputation = current_reputation.saturating_sub(reason.reputation_penalty());
            ReputationScores::<T>::insert(&account, updated_reputation);

            SlashHistory::<T>::mutate(&account, |history| {
                let record = SlashRecord {
                    reason,
                    amount: outcome.slashed_amount,
                    applied_bps: outcome.applied_bps,
                    epoch,
                };
                if history.try_push(record.clone()).is_err() {
                    let _ = history.remove(0);
                    let _ = history.try_push(record);
                }
            });

            Self::deposit_event(Event::AccountSlashed {
                account,
                amount: outcome.slashed_amount,
                applied_bps: outcome.applied_bps,
                reason,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        pub fn balance_of(account: &T::AccountId) -> u128 {
            RewardBalances::<T>::get(account)
        }

        pub fn reputation_of(account: &T::AccountId) -> u32 {
            ReputationScores::<T>::get(account).max(DEFAULT_REPUTATION)
        }
    }
}
