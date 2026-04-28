#![cfg_attr(not(feature = "std"), no_std)]

mod reputation;
mod shapley;
mod slashing;

#[cfg(test)]
mod tests;

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;
use sp_std::vec::Vec;

pub use pallet::*;
pub use reputation::{update_reputation, DEFAULT_REPUTATION, MAX_REPUTATION};
pub use shapley::{approximate_shapley_weights, ContributionScore};
pub use slashing::{apply_slash, SlashOutcome, SlashReason};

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

#[derive(Clone)]
struct AggregatedContribution<AccountId> {
    account: AccountId,
    total_samples: u32,
    total_steps: u32,
    commitment_count: u32,
    shard_markers: Vec<(u64, u16)>,
    total_norm: u128,
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{pallet_prelude::*, weights::Weight, BoundedVec};
    use frame_system::pallet_prelude::*;
    use sp_runtime::Perbill;
    use sp_std::{vec, vec::Vec};

    use super::{
        apply_slash, approximate_shapley_weights, update_reputation, AggregatedContribution,
        ContributionScore, ReputationUpdate, RewardRecipient, SlashReason, SlashRecord,
        DEFAULT_REPUTATION, MAX_REPUTATION,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_fl_pow::Config
    {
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

    /// Records the last epoch for which rewards were settled.
    #[pallet::storage]
    #[pallet::getter(fn last_settled_epoch)]
    pub type LastSettledEpoch<T: Config> = StorageValue<_, u32, ValueQuery>;

    /// Tracks the number of verified commitments per worker for a given epoch.
    /// Maps (epoch, worker) to commitment count.
    #[pallet::storage]
    #[pallet::getter(fn epoch_worker_commitments)]
    pub type EpochWorkerCommitments<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, u32, Blake2_128Concat, T::AccountId, u32, ValueQuery>;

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
        EpochRewardsSettled {
            epoch: u32,
            num_recipients: u32,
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

        /// Record that a worker submitted a verified commitment for a given epoch.
        /// Called by off-chain or other pallets to track per-epoch contributions.
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(5_000, 0))]
        pub fn record_epoch_commitment(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
        ) -> DispatchResult {
            ensure_root(origin)?;
            EpochWorkerCommitments::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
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

        fn aggregate_verified_contributions(
            prev_epoch: u32,
        ) -> Vec<AggregatedContribution<T::AccountId>> {
            let mut aggregates: Vec<AggregatedContribution<T::AccountId>> = Vec::new();

            for (_task_id, commitments) in flchain_fl_pow::VerifiedCommitments::<T>::iter() {
                for commitment in commitments
                    .into_iter()
                    .filter(|entry| entry.epoch == prev_epoch)
                {
                    if let Some(existing) = aggregates
                        .iter_mut()
                        .find(|entry| commitment.worker == entry.account)
                    {
                        existing.total_samples = existing
                            .total_samples
                            .saturating_add(commitment.num_samples);
                        existing.total_steps =
                            existing.total_steps.saturating_add(commitment.num_steps);
                        existing.commitment_count = existing.commitment_count.saturating_add(1);
                        existing.total_norm = existing
                            .total_norm
                            .saturating_add(commitment.gradient_norm_quantized);
                        let marker = (commitment.task_id, commitment.shard_index);
                        if !existing.shard_markers.contains(&marker) {
                            existing.shard_markers.push(marker);
                        }
                        continue;
                    }

                    aggregates.push(AggregatedContribution {
                        account: commitment.worker,
                        total_samples: commitment.num_samples,
                        total_steps: commitment.num_steps,
                        commitment_count: 1,
                        shard_markers: vec![(commitment.task_id, commitment.shard_index)],
                        total_norm: commitment.gradient_norm_quantized,
                    });
                }
            }

            aggregates
        }

        fn fallback_contribution_scores(prev_epoch: u32) -> Vec<ContributionScore<T::AccountId>> {
            let mut contributors = Vec::new();
            let mut iter = EpochWorkerCommitments::<T>::iter_prefix(prev_epoch);
            while let Some((worker, count)) = iter.next() {
                if count > 0 {
                    contributors.push(ContributionScore {
                        account: worker,
                        total_samples: count.saturating_mul(128),
                        total_steps: count.saturating_mul(50),
                        commitment_count: count,
                        shard_coverage: count,
                        quality_score: 10_000,
                    });
                }
            }
            contributors
        }

        fn epoch_contribution_scores(prev_epoch: u32) -> Vec<ContributionScore<T::AccountId>> {
            let aggregates = Self::aggregate_verified_contributions(prev_epoch);
            if aggregates.is_empty() {
                return Self::fallback_contribution_scores(prev_epoch);
            }

            let total_commitments: u128 = aggregates
                .iter()
                .map(|entry| entry.commitment_count as u128)
                .sum();
            let total_norm: u128 = aggregates.iter().map(|entry| entry.total_norm).sum();
            let mean_norm = if total_commitments == 0u128 {
                0u128
            } else {
                total_norm / total_commitments
            };

            aggregates
                .into_iter()
                .map(|entry| {
                    let avg_norm = entry.total_norm / entry.commitment_count.max(1) as u128;
                    let deviation = avg_norm.abs_diff(mean_norm);
                    let quality_penalty = if mean_norm == 0u128 {
                        0u128
                    } else {
                        deviation
                            .saturating_mul(10_000)
                            .saturating_div(mean_norm.max(1))
                            .min(10_000)
                    };
                    ContributionScore {
                        account: entry.account,
                        total_samples: entry.total_samples,
                        total_steps: entry.total_steps,
                        commitment_count: entry.commitment_count,
                        shard_coverage: entry.shard_markers.len() as u32,
                        quality_score: 10_000u32.saturating_sub(quality_penalty as u32),
                    }
                })
                .collect()
        }

        /// Settle rewards for the previous epoch.
        ///
        /// Reads verified FL-PoW commitments for `prev_epoch`, aggregates worker
        /// contribution statistics, approximates Shapley weights via sampled
        /// permutations, and distributes the fixed per-commitment reward pool.
        pub fn settle_epoch_rewards(prev_epoch: u32) {
            // Avoid double-settlement.
            if prev_epoch == 0 || LastSettledEpoch::<T>::get() >= prev_epoch {
                return;
            }

            let contributions = Self::epoch_contribution_scores(prev_epoch);

            if contributions.is_empty() {
                LastSettledEpoch::<T>::put(prev_epoch);
                Self::deposit_event(Event::EpochRewardsSettled {
                    epoch: prev_epoch,
                    num_recipients: 0,
                });
                return;
            }

            // Base reward pool per epoch (fixed for now; in production this
            // comes from token inflation or task budgets).
            let base_reward_per_commitment: u128 = 100;
            let total_reward_pool = base_reward_per_commitment.saturating_mul(
                contributions
                    .iter()
                    .map(|entry| entry.commitment_count as u128)
                    .sum::<u128>(),
            );
            let weights = approximate_shapley_weights(&contributions);

            let num_recipients = contributions.len() as u32;
            for (contribution, (_, weight)) in contributions.iter().zip(weights.iter()) {
                let weight_parts: u32 = weight.deconstruct();
                let reward = total_reward_pool
                    .saturating_mul(weight_parts as u128)
                    .saturating_div(Perbill::one().deconstruct() as u128);

                RewardBalances::<T>::mutate(&contribution.account, |balance| {
                    *balance = balance.saturating_add(reward);
                });

                let contribution_score = weight_parts;
                let current =
                    Self::reputation_scores(&contribution.account).max(DEFAULT_REPUTATION);
                let updated = update_reputation(current, contribution_score, false);
                ReputationScores::<T>::insert(&contribution.account, updated.min(MAX_REPUTATION));

                Self::deposit_event(Event::RewardDistributed {
                    account: contribution.account.clone(),
                    amount: reward,
                    reputation: updated,
                });
            }

            LastSettledEpoch::<T>::put(prev_epoch);
            Self::deposit_event(Event::EpochRewardsSettled {
                epoch: prev_epoch,
                num_recipients,
            });
        }
    }
}

/// Implement `EpochObserver` for the rewards pallet.
/// On new epoch N, settle rewards for epoch N-1.
impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(epoch: u32) {
        let prev_epoch = epoch.saturating_sub(1);
        pallet::Pallet::<T>::settle_epoch_rewards(prev_epoch);
    }
}
