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

#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub enum SketchVerificationStatus {
    Verified,
    SketchMismatch,
    PayloadInconsistency,
    MissingOpening,
}

#[frame_support::pallet]
pub mod pallet {
    use frame_support::traits::NamedReservableCurrency;
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_runtime::Perbill;
    use sp_runtime::traits::Zero;
    use sp_std::vec::Vec;

    use flchain_task_registry::WORKER_RESERVE_ID;

    use super::{
        ContributionScore, DEFAULT_REPUTATION, MAX_REPUTATION, ReputationUpdate, RewardRecipient,
        SketchVerificationStatus, SlashReason, SlashRecord, apply_slash,
        approximate_shapley_weights, update_reputation,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_fl_pow::Config
    {
        #[pallet::constant]
        type MaxRewardRecipients: Get<u32>;

        #[pallet::constant]
        type MaxSlashHistory: Get<u32>;

        /// Staking currency. Must be the same underlying currency (and named
        /// reserve) the task-registry pallet reserves the worker bond in, so
        /// slashing here actually reduces the worker's reserved stake.
        type Currency: frame_support::traits::NamedReservableCurrency<
                Self::AccountId,
                ReserveIdentifier = [u8; 8],
            >;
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

    /// Bounded settlement input index keyed by epoch and worker.
    ///
    /// Epoch settlement batches iterate this prefix and remove processed entries,
    /// so each batch reads at most `MaxRewardRecipients + 1` records.
    #[pallet::storage]
    #[pallet::getter(fn epoch_contributions)]
    pub type EpochContributions<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        ContributionScore<T::AccountId>,
        OptionQuery,
    >;

    /// Indexed audit failures supplied by the verifier/root path.
    #[pallet::storage]
    #[pallet::getter(fn epoch_audit_failures)]
    pub type EpochAuditFailures<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Marks epoch contributions that came from V2 sketch-verified tasks.
    #[pallet::storage]
    #[pallet::getter(fn epoch_requires_sketch)]
    pub type EpochRequiresSketch<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        bool,
        ValueQuery,
    >;

    /// Off-chain verifier / aggregation service result for a V2 worker epoch.
    #[pallet::storage]
    #[pallet::getter(fn epoch_sketch_status)]
    pub type EpochSketchStatus<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        u32,
        Blake2_128Concat,
        T::AccountId,
        SketchVerificationStatus,
        OptionQuery,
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
        /// The account's reserved on-chain worker bond was slashed (burned) by
        /// `applied_bps` for `reason`.
        StakeSlashed {
            account: T::AccountId,
            applied_bps: u16,
            reason: SlashReason,
        },
        EpochRewardsSettled {
            epoch: u32,
            num_recipients: u32,
        },
        EpochSketchStatusRecorded {
            epoch: u32,
            account: T::AccountId,
            status: SketchVerificationStatus,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TooManyRecipients,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn fund_account(
            origin: OriginFor<T>,
            account: T::AccountId,
            amount: u128,
        ) -> DispatchResult {
            ensure_root(origin)?;
            let who = account;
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
        #[pallet::weight(Weight::from_parts(500_000_000, 0))]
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
        #[pallet::weight(Weight::from_parts(500_000_000, 0))]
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
        #[pallet::weight(Weight::from_parts(200_000_000, 0))]
        pub fn slash_account(
            origin: OriginFor<T>,
            account: T::AccountId,
            reason: SlashReason,
            epoch: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::slash_account_for_reason(account, reason, epoch);
            Ok(())
        }

        /// Record that a worker submitted a verified commitment for a given epoch.
        /// Called by off-chain or other pallets to track per-epoch contributions.
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn record_epoch_commitment(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
        ) -> DispatchResult {
            ensure_root(origin)?;
            EpochWorkerCommitments::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
            });
            EpochContributions::<T>::mutate(epoch, &worker, |maybe_score| {
                let mut score = maybe_score.take().unwrap_or_else(|| ContributionScore {
                    account: worker.clone(),
                    total_samples: 0,
                    total_steps: 0,
                    commitment_count: 0,
                    shard_coverage: 0,
                    quality_score: 10_000,
                });
                score.total_samples = score.total_samples.saturating_add(128);
                score.total_steps = score.total_steps.saturating_add(50);
                score.commitment_count = score.commitment_count.saturating_add(1);
                score.shard_coverage = score.shard_coverage.saturating_add(1);
                *maybe_score = Some(score);
            });
            Ok(())
        }

        #[pallet::call_index(5)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn record_epoch_contribution(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
            total_samples: u32,
            total_steps: u32,
            shard_coverage: u32,
            quality_score: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            EpochWorkerCommitments::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
            });
            EpochContributions::<T>::mutate(epoch, &worker, |maybe_score| {
                let mut score = maybe_score.take().unwrap_or_else(|| ContributionScore {
                    account: worker.clone(),
                    total_samples: 0,
                    total_steps: 0,
                    commitment_count: 0,
                    shard_coverage: 0,
                    quality_score: 10_000,
                });
                let prior_commitments = score.commitment_count;
                score.total_samples = score.total_samples.saturating_add(total_samples);
                score.total_steps = score.total_steps.saturating_add(total_steps);
                score.commitment_count = score.commitment_count.saturating_add(1);
                score.shard_coverage = score.shard_coverage.saturating_add(shard_coverage);
                score.quality_score = if prior_commitments == 0 {
                    quality_score.min(10_000)
                } else {
                    let total_quality = (score.quality_score as u64)
                        .saturating_mul(prior_commitments as u64)
                        .saturating_add(quality_score.min(10_000) as u64);
                    total_quality
                        .saturating_div(score.commitment_count as u64)
                        .min(10_000) as u32
                };
                *maybe_score = Some(score);
            });
            Ok(())
        }

        #[pallet::call_index(8)]
        #[pallet::weight(Weight::from_parts(50_000_000, 0))]
        pub fn record_epoch_v2_contribution(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
            total_samples: u32,
            total_steps: u32,
            shard_coverage: u32,
            quality_score: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::record_contribution_internal(
                epoch,
                worker.clone(),
                total_samples,
                total_steps,
                shard_coverage,
                quality_score,
            );
            EpochRequiresSketch::<T>::insert(epoch, worker, true);
            Ok(())
        }

        #[pallet::call_index(6)]
        #[pallet::weight(Weight::from_parts(30_000_000, 0))]
        pub fn record_epoch_audit_failure(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
        ) -> DispatchResult {
            ensure_root(origin)?;
            EpochAuditFailures::<T>::insert(epoch, worker, true);
            Ok(())
        }

        #[pallet::call_index(9)]
        #[pallet::weight(Weight::from_parts(30_000_000, 0))]
        pub fn record_epoch_sketch_status(
            origin: OriginFor<T>,
            epoch: u32,
            worker: T::AccountId,
            status: SketchVerificationStatus,
        ) -> DispatchResult {
            ensure_root(origin)?;
            EpochSketchStatus::<T>::insert(epoch, &worker, status);
            Self::deposit_event(Event::EpochSketchStatusRecorded {
                epoch,
                account: worker,
                status,
            });
            Ok(())
        }

        #[pallet::call_index(7)]
        #[pallet::weight(
            Weight::from_parts(100_000_000, 0)
                .saturating_mul(u64::from((*max_recipients).min(T::MaxRewardRecipients::get()).max(1)))
        )]
        pub fn settle_epoch_rewards_batch(
            origin: OriginFor<T>,
            epoch: u32,
            max_recipients: u32,
        ) -> DispatchResult {
            ensure_root(origin)?;
            Self::settle_epoch_rewards_batch_internal(epoch, max_recipients);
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

        fn slash_account_for_reason(account: T::AccountId, reason: SlashReason, epoch: u32) {
            let prior_offences = Self::slash_count(&account);
            let current_balance = Self::reward_balances(&account);
            let outcome = apply_slash(current_balance, &reason, prior_offences);
            RewardBalances::<T>::insert(&account, outcome.remaining_balance);
            SlashCount::<T>::insert(&account, prior_offences.saturating_add(1));

            // Slash the reserved on-chain worker bond by the same fraction, so a
            // worker with zero internal reward balance still faces a real
            // economic penalty (the slashed stake is burned). This is the fix for
            // "slashing only burns internal ledger balances → cheating is not
            // negative-EV".
            let reserved = <T as Config>::Currency::reserved_balance_named(
                &WORKER_RESERVE_ID,
                &account,
            );
            if !reserved.is_zero() && outcome.applied_bps > 0 {
                let fraction = Perbill::from_rational(outcome.applied_bps as u32, 10_000u32);
                let stake_slash = fraction * reserved;
                if !stake_slash.is_zero() {
                    let (_imbalance, _remainder) = <T as Config>::Currency::slash_reserved_named(
                        &WORKER_RESERVE_ID,
                        &account,
                        stake_slash,
                    );
                    Self::deposit_event(Event::StakeSlashed {
                        account: account.clone(),
                        applied_bps: outcome.applied_bps,
                        reason,
                    });
                }
            }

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
        }

        fn record_contribution_internal(
            epoch: u32,
            worker: T::AccountId,
            total_samples: u32,
            total_steps: u32,
            shard_coverage: u32,
            quality_score: u32,
        ) {
            EpochWorkerCommitments::<T>::mutate(epoch, &worker, |count| {
                *count = count.saturating_add(1);
            });
            EpochContributions::<T>::mutate(epoch, &worker, |maybe_score| {
                let mut score = maybe_score.take().unwrap_or_else(|| ContributionScore {
                    account: worker.clone(),
                    total_samples: 0,
                    total_steps: 0,
                    commitment_count: 0,
                    shard_coverage: 0,
                    quality_score: 10_000,
                });
                let prior_commitments = score.commitment_count;
                score.total_samples = score.total_samples.saturating_add(total_samples);
                score.total_steps = score.total_steps.saturating_add(total_steps);
                score.commitment_count = score.commitment_count.saturating_add(1);
                score.shard_coverage = score.shard_coverage.saturating_add(shard_coverage);
                score.quality_score = if prior_commitments == 0 {
                    quality_score.min(10_000)
                } else {
                    let total_quality = (score.quality_score as u64)
                        .saturating_mul(prior_commitments as u64)
                        .saturating_add(quality_score.min(10_000) as u64);
                    total_quality
                        .saturating_div(score.commitment_count as u64)
                        .min(10_000) as u32
                };
                *maybe_score = Some(score);
            });
        }

        fn remove_epoch_worker_state(epoch: u32, account: &T::AccountId) {
            EpochAuditFailures::<T>::remove(epoch, account);
            EpochSketchStatus::<T>::remove(epoch, account);
            EpochRequiresSketch::<T>::remove(epoch, account);
            EpochContributions::<T>::remove(epoch, account);
            EpochWorkerCommitments::<T>::remove(epoch, account);
        }

        /// Settle rewards for the previous epoch.
        ///
        /// Processes at most `MaxRewardRecipients` indexed workers. Larger
        /// epochs must be advanced with repeated root batch calls.
        pub fn settle_epoch_rewards(prev_epoch: u32) {
            Self::settle_epoch_rewards_batch_internal(prev_epoch, T::MaxRewardRecipients::get());
        }

        pub fn settle_epoch_rewards_batch_internal(prev_epoch: u32, max_recipients: u32) -> u32 {
            if prev_epoch == 0 || LastSettledEpoch::<T>::get() >= prev_epoch {
                return 0;
            }

            let limit = max_recipients.min(T::MaxRewardRecipients::get()).max(1) as usize;
            let contributions: Vec<ContributionScore<T::AccountId>> =
                EpochContributions::<T>::iter_prefix(prev_epoch)
                    .take(limit)
                    .filter_map(|(_, score)| (score.commitment_count > 0).then_some(score))
                    .collect();

            if contributions.is_empty() {
                if EpochContributions::<T>::iter_prefix(prev_epoch)
                    .next()
                    .is_none()
                {
                    LastSettledEpoch::<T>::put(prev_epoch);
                    Self::deposit_event(Event::EpochRewardsSettled {
                        epoch: prev_epoch,
                        num_recipients: 0,
                    });
                }
                return 0;
            }

            let mut eligible_contributions = Vec::new();
            for contribution in contributions.into_iter() {
                let account = contribution.account.clone();
                if EpochAuditFailures::<T>::get(prev_epoch, &account) {
                    Self::slash_account_for_reason(
                        account.clone(),
                        SlashReason::AuditFailure,
                        prev_epoch,
                    );
                    Self::remove_epoch_worker_state(prev_epoch, &account);
                } else if let Some(reason) = Self::v2_sketch_slash_reason(prev_epoch, &account) {
                    Self::slash_account_for_reason(account.clone(), reason, prev_epoch);
                    Self::remove_epoch_worker_state(prev_epoch, &account);
                } else {
                    eligible_contributions.push(contribution);
                }
            }

            if eligible_contributions.is_empty() {
                if EpochContributions::<T>::iter_prefix(prev_epoch)
                    .next()
                    .is_none()
                {
                    LastSettledEpoch::<T>::put(prev_epoch);
                }
                Self::deposit_event(Event::EpochRewardsSettled {
                    epoch: prev_epoch,
                    num_recipients: 0,
                });
                return 0;
            }

            let base_reward_per_commitment: u128 = 100;
            let total_reward_pool = base_reward_per_commitment.saturating_mul(
                eligible_contributions
                    .iter()
                    .map(|entry| entry.commitment_count as u128)
                    .sum::<u128>(),
            );
            let weights = approximate_shapley_weights(&eligible_contributions);

            let mut num_recipients = 0u32;
            for (account, weight) in weights.into_iter() {
                if !eligible_contributions
                    .iter()
                    .any(|entry| entry.account == account)
                {
                    continue;
                }

                let weight_parts: u32 = weight.deconstruct();
                let reward = total_reward_pool
                    .saturating_mul(weight_parts as u128)
                    .saturating_div(Perbill::one().deconstruct() as u128);

                RewardBalances::<T>::mutate(&account, |balance| {
                    *balance = balance.saturating_add(reward);
                });

                let contribution_score = weight_parts;
                let current = Self::reputation_scores(&account).max(DEFAULT_REPUTATION);
                let updated = update_reputation(current, contribution_score, false);
                ReputationScores::<T>::insert(&account, updated.min(MAX_REPUTATION));

                Self::deposit_event(Event::RewardDistributed {
                    account: account.clone(),
                    amount: reward,
                    reputation: updated,
                });
                EpochContributions::<T>::remove(prev_epoch, &account);
                EpochWorkerCommitments::<T>::remove(prev_epoch, &account);
                EpochRequiresSketch::<T>::remove(prev_epoch, &account);
                EpochSketchStatus::<T>::remove(prev_epoch, &account);
                num_recipients = num_recipients.saturating_add(1);
            }

            if EpochContributions::<T>::iter_prefix(prev_epoch)
                .next()
                .is_none()
            {
                LastSettledEpoch::<T>::put(prev_epoch);
            }
            Self::deposit_event(Event::EpochRewardsSettled {
                epoch: prev_epoch,
                num_recipients,
            });

            num_recipients
        }

        fn v2_sketch_slash_reason(epoch: u32, account: &T::AccountId) -> Option<SlashReason> {
            if !EpochRequiresSketch::<T>::get(epoch, account) {
                return None;
            }

            match EpochSketchStatus::<T>::get(epoch, account) {
                Some(SketchVerificationStatus::Verified) => None,
                Some(SketchVerificationStatus::SketchMismatch) => Some(SlashReason::SketchMismatch),
                Some(SketchVerificationStatus::PayloadInconsistency) => {
                    Some(SlashReason::PayloadInconsistency)
                }
                Some(SketchVerificationStatus::MissingOpening) | None => {
                    Some(SlashReason::MissingSketchOpening)
                }
            }
        }
    }
}

/// Implement `EpochObserver` for the rewards pallet.
/// On new epoch N, settle rewards for epoch N-1.
impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(_epoch: u32) {
        // Settlement is an explicit root batch operation. The epoch hook must
        // not scan reward, commitment, or audit-result storage.
    }
}
