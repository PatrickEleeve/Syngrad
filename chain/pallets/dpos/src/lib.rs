#![cfg_attr(not(feature = "std"), no_std)]
// The storage/cleanup queue uses a nested bounded-vec type that is clearer
// inline than behind an alias in this pallet.
#![allow(clippy::type_complexity)]

extern crate alloc;

mod election;
mod rotation;
pub mod weights;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;

#[cfg(feature = "runtime-benchmarks")]
pub trait BenchmarkHelper<AccountId> {
    fn register_session_keys(who: &AccountId);
}

#[cfg(feature = "runtime-benchmarks")]
impl<AccountId> BenchmarkHelper<AccountId> for () {
    fn register_session_keys(_who: &AccountId) {}
}

#[cfg(test)]
mod tests;

use crate::weights::WeightInfo;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::traits::Get;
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

    use frame_support::{BoundedVec, pallet_prelude::*, traits::ReservableCurrency};
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::Saturating;

    use super::{DelegateCandidate, Delegation, EpochObserver, elect_delegates};
    use crate::weights::WeightInfo;

    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        #[pallet::constant]
        type MaxCandidates: Get<u32>;

        #[pallet::constant]
        type MaxActiveDelegates: Get<u32>;

        /// Minimum self-bond required for a delegate candidate.
        #[pallet::constant]
        type MinCandidateStake: Get<u128>;

        /// Filter for candidates that have registered session keys. Wired to
        /// `pallet_session::NextKeys` in the runtime: candidates without keys
        /// are skipped by the election, otherwise pallet-session would
        /// silently drop them and shrink the authority set.
        type SessionKeyRegistered: frame_support::traits::Contains<Self::AccountId>;

        /// Blocks a released bond/delegation stays reserved before
        /// `withdraw_unbonded` can claim it. Must cover at least two full
        /// sessions (planning lag) and the GRANDPA equivocation
        /// `ReportLongevity`, or an offender can exit before being slashed.
        #[pallet::constant]
        type UnbondingDelayBlocks: Get<u32>;

        /// Maximum concurrently unbonding chunks per account.
        #[pallet::constant]
        type MaxUnbondingChunks: Get<u32>;

        /// Maximum delegations processed per `clear_delegations_for` call
        /// (candidate unregister / slash eviction). The bound keeps a popular
        /// candidate's delegator set from blowing a fixed extrinsic weight
        /// (Codex P1); any remainder is finished by `crank_delegation_cleanup`.
        #[pallet::constant]
        type MaxDelegationsPerCleanup: Get<u32>;

        /// Maximum candidates awaiting bounded delegation cleanup at once
        /// (the `DelegationCleanupPending` queue). Keeps the pending queue
        /// itself bounded (Codex P1).
        #[pallet::constant]
        type MaxPendingCleanupCandidates: Get<u32>;

        /// Tuple of pallets that observe epoch transitions.
        type EpochObservers: EpochObserver;

        /// Currency used to lock candidate bonds and delegated stake.
        type StakeCurrency: ReservableCurrency<Self::AccountId, Balance = u128>;

        /// Weight information for the pallet's extrinsics and epoch-boundary hook.
        type WeightInfo: crate::weights::WeightInfo;

        /// Benchmark-only hook: puts whatever `SessionKeyRegistered` checks
        /// on record for an account, so `run_election` can be benchmarked on
        /// a runtime with a real key filter.
        #[cfg(feature = "runtime-benchmarks")]
        type BenchmarkHelper: crate::BenchmarkHelper<Self::AccountId>;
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

    /// Candidates whose delegation cleanup hit `MaxDelegationsPerCleanup` and
    /// still have stale delegations to clear, paired with a RESUME CURSOR (the
    /// last delegator examined) so each crank continues where the previous one
    /// stopped instead of re-scanning the whole map (Codex P1). A QUEUE (not a
    /// single marker) so several candidates can await cleanup at once. Drained
    /// by the permissionless `crank_delegation_cleanup` extrinsic.
    #[pallet::storage]
    #[pallet::getter(fn delegation_cleanup_pending)]
    pub type DelegationCleanupPending<T: Config> = StorageValue<
        _,
        BoundedVec<(T::AccountId, Option<T::AccountId>), T::MaxPendingCleanupCandidates>,
        ValueQuery,
    >;

    /// Slash leftovers that could not join [`DelegationCleanupPending`]
    /// because the bounded queue was full. The offence path still does only
    /// one `MaxDelegationsPerCleanup` batch; this map is the durable remainder
    /// and is drained one candidate-batch per `crank_delegation_cleanup`
    /// (Codex P1 — do not inline-drain the whole map in the slash).
    #[pallet::storage]
    #[pallet::getter(fn delegation_cleanup_overflow)]
    pub type DelegationCleanupOverflow<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, Option<T::AccountId>>;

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

    /// Validator set planned by `new_session`, promoted to `ActiveDelegates`
    /// when the session actually starts (pallet-session plans one session
    /// ahead; `active_delegates()` must reflect who is authoring *now*).
    #[pallet::storage]
    #[pallet::getter(fn planned_delegates)]
    pub type PlannedDelegates<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxActiveDelegates>, OptionQuery>;

    /// Released bonds/delegations waiting out the unbonding delay:
    /// (amount, withdrawable_at_block). Funds stay reserved (slashable).
    #[pallet::storage]
    #[pallet::getter(fn unbonding_queue)]
    pub type UnbondingQueue<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::AccountId,
        BoundedVec<(u128, BlockNumberFor<T>), T::MaxUnbondingChunks>,
        ValueQuery,
    >;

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
        /// No keyed candidate was available; the previous validator set was
        /// retained (pallet-session got `None`).
        ElectionSkippedEmptySet {
            session: u32,
        },
        /// A bond/delegation entered the unbonding queue.
        UnbondQueued {
            account: T::AccountId,
            amount: u128,
            withdrawable_at: BlockNumberFor<T>,
        },
        /// Matured unbonding chunks were released.
        UnbondWithdrawn {
            account: T::AccountId,
            amount: u128,
        },
        /// An offence slashed a candidate's reserved stake.
        CandidateSlashed {
            account: T::AccountId,
            amount: u128,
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
        /// The account has too many concurrently unbonding chunks.
        TooManyUnbondingChunks,
        /// Codex P2: the bounded delegation-cleanup queue is full, so a
        /// candidate with leftover delegations cannot be queued for cleanup —
        /// refuse the removal rather than orphan its delegators.
        CleanupQueueFull,
        /// A previous unregister/slash still has leftover delegations queued
        /// or in the slash overflow map. Re-registering would inherit that
        /// stale `DelegatedStake`.
        CleanupInProgress,
        /// No matured unbonding chunks to withdraw.
        NothingToWithdraw,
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
                    !Candidates::<T>::contains_key(&candidate.delegate_id),
                    "duplicate DPoS genesis candidate configured"
                );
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

            // NOTE (Codex P1): do NOT apply the `SessionKeyRegistered` filter
            // here. `construct_runtime` builds Dpos BEFORE Session, so
            // `pallet_session::NextKeys` is not yet populated when this
            // genesis runs — the filter would reject every configured
            // candidate and write an EMPTY `ActiveDelegates`. The keyed filter
            // IS applied by `plan_election` when Session's genesis invokes this
            // pallet as SessionManager (keys are present then), which
            // overwrites this set with the keyed subset.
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

    // Epoch transitions are driven by pallet-session (this pallet is the
    // SessionManager, see the impls at the bottom of the module); the former
    // block-counter election in on_initialize was removed with it.

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register_candidate())]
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
            let is_new = existing.is_none();
            if is_new {
                ensure!(
                    !Self::has_pending_cleanup(&who),
                    Error::<T>::CleanupInProgress
                );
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
                Self::queue_unbond(&who, old_stake - stake)?;
            }

            // Signed callers must pass `reputation == 0` (no self-reported
            // reputation), so preserve an existing candidate's stored
            // reputation on signed stake updates instead of resetting it to 0.
            let stored_reputation = match (&maybe_signer, &existing) {
                (Some(_), Some(candidate)) => candidate.reputation,
                _ => reputation,
            };

            Candidates::<T>::insert(
                &who,
                DelegateCandidate {
                    delegate_id: who.clone(),
                    stake,
                    reputation: stored_reputation,
                },
            );

            Self::deposit_event(Event::CandidateRegistered {
                account: who.clone(),
                stake,
                reputation: stored_reputation,
            });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(
            T::WeightInfo::unregister_candidate().saturating_add(
                T::WeightInfo::crank_delegation_cleanup(T::MaxDelegationsPerCleanup::get())
            )
        )]
        #[frame_support::transactional]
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
            // Funds stay reserved through the unbonding delay so a pending
            // offence report can still slash them.
            Self::queue_unbond(&who, candidate.stake)?;
            // Delegations to the removed candidate are no longer backed by an
            // active candidacy; clear them so they cannot re-activate on a
            // later re-registration. If leftover delegations can't be queued
            // (queue full), refuse the removal (Codex P2) — it would orphan
            // those delegators.
            Self::clear_delegations_for(&who)?;
            CandidateCount::<T>::mutate(|count| *count = count.saturating_sub(1));

            Self::deposit_event(Event::CandidateRemoved { account: who });
            Ok(())
        }

        /// Release every matured unbonding chunk of the caller.
        #[pallet::call_index(5)]
        #[pallet::weight(T::WeightInfo::unregister_candidate())]
        pub fn withdraw_unbonded(origin: OriginFor<T>) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();
            let mut matured: u128 = 0;
            UnbondingQueue::<T>::mutate(&who, |chunks| {
                chunks.retain(|(amount, at)| {
                    if *at <= now {
                        matured = matured.saturating_add(*amount);
                        false
                    } else {
                        true
                    }
                });
            });
            ensure!(matured > 0, Error::<T>::NothingToWithdraw);
            // Release what is actually reserved. A slash reduces the reserve
            // in one rounded step while reducing each tracked component by
            // its own rounded fraction, so the tracked chunks can exceed the
            // remaining reserve by a few units. Demanding an EXACT unreserve
            // then failed permanently and locked every matured chunk with no
            // path to release; the shortfall was already slashed, so treat
            // it as such and report what really moved.
            let unreleased = T::StakeCurrency::unreserve(&who, matured);
            let released = matured.saturating_sub(unreleased);
            if UnbondingQueue::<T>::get(&who).is_empty() {
                UnbondingQueue::<T>::remove(&who);
            }
            // The matured chunks were dropped from the queue above. If the
            // account's reserve was drained externally (e.g. a prior slash
            // consumed it), there is nothing left to release; the chunks are
            // still processed so a permanently-unreleasable chunk cannot
            // strand the queue.
            if released == 0 {
                return Ok(());
            }
            Self::deposit_event(Event::UnbondWithdrawn {
                account: who,
                amount: released,
            });
            Ok(())
        }

        #[pallet::call_index(6)]
        #[pallet::weight(T::WeightInfo::crank_delegation_cleanup(
            T::MaxDelegationsPerCleanup::get()
        ))]
        pub fn crank_delegation_cleanup(origin: OriginFor<T>) -> DispatchResult {
            ensure_signed(origin)?;
            // Codex P1: finish a bounded delegation cleanup left over from a
            // candidate unregister / slash eviction that hit its per-call cap.
            // Process the queue head; if it still has leftovers it re-queues
            // itself, so multiple candidates awaiting cleanup are drained one
            // per call.
            // Slash overflow first: those leftovers have no queue slot and
            // must not wait behind voluntary unregisters (Codex P1).
            if let Some((who, cursor)) = DelegationCleanupOverflow::<T>::iter().next() {
                let _ = Self::continue_cleanup(&who, cursor, true);
                return Ok(());
            }
            let queue = DelegationCleanupPending::<T>::get();
            if let Some((first, _)) = queue.first().cloned() {
                let _ = Self::clear_delegations_for(&first);
            }
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(T::WeightInfo::run_election(T::MaxCandidates::get()))]
        pub fn run_election(origin: OriginFor<T>) -> DispatchResult {
            ensure_root(origin)?;

            // Route through the same key-filtered election the session
            // planner uses and stage the result in `PlannedDelegates` for the
            // next session boundary. Do not overwrite `ActiveDelegates` or
            // increment `ElectionRound` immediately: `ActiveDelegates` must
            // stay in sync with `Session::validators()`, and `do_start_session`
            // promotes `PlannedDelegates` and advances `ElectionRound` once
            // when the session activates.
            let _delegate_ids = Self::plan_election().ok_or(Error::<T>::NoCandidates)?;
            Ok(())
        }

        #[pallet::call_index(3)]
        #[pallet::weight(T::WeightInfo::delegate())]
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
                Self::queue_unbond(&delegator, existing_amount - amount)?;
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
        #[pallet::weight(T::WeightInfo::undelegate())]
        pub fn undelegate(origin: OriginFor<T>) -> DispatchResult {
            let delegator = ensure_signed(origin)?;
            let delegation =
                Delegations::<T>::get(&delegator).ok_or(Error::<T>::DelegationNotFound)?;

            Self::queue_unbond(&delegator, delegation.amount)?;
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

        /// Move `amount` of the account's reserved stake into the unbonding
        /// queue. Funds remain reserved (and therefore slashable) until the
        /// delay elapses and `withdraw_unbonded` releases them.
        fn queue_unbond(account: &T::AccountId, amount: u128) -> DispatchResult {
            if amount == 0 {
                return Ok(());
            }
            let withdrawable_at = <frame_system::Pallet<T>>::block_number()
                .saturating_add(T::UnbondingDelayBlocks::get().into());
            UnbondingQueue::<T>::try_mutate(account, |chunks| -> DispatchResult {
                if chunks.try_push((amount, withdrawable_at)).is_err() {
                    // The queue is full. MERGE into the newest chunk and
                    // extend its maturity instead of failing: the only
                    // caller that ignores this result is `slash_offender`,
                    // where a dropped push stranded the offender's entire
                    // remaining stake in the reserve with no release path
                    // (the Candidates record is gone by then).
                    let last = chunks
                        .last_mut()
                        .ok_or(Error::<T>::TooManyUnbondingChunks)?;
                    last.0 = last.0.saturating_add(amount);
                    last.1 = last.1.max(withdrawable_at);
                }
                Ok(())
            })?;
            Self::deposit_event(Event::UnbondQueued {
                account: account.clone(),
                amount,
                withdrawable_at,
            });
            Ok(())
        }

        /// Drop every delegation targeting `removed` when it leaves candidacy.
        /// The delegators' funds are queued for unbonding (they stay reserved
        /// and slashable through the delay) and the removed account's
        /// `DelegatedStake` is zeroed, so a stale delegation cannot silently
        /// re-activate if the account re-registers later.
        /// Scan up to `MaxDelegationsPerCleanup` entries starting at `resume`,
        /// deleting delegations to `removed`. Returns `(more, cursor)`: whether
        /// entries remain unexamined and the resume point for the next batch.
        fn clear_delegations_batch(
            removed: &T::AccountId,
            resume: Option<T::AccountId>,
        ) -> (bool, Option<T::AccountId>) {
            let max = T::MaxDelegationsPerCleanup::get();
            let iter = match &resume {
                Some(last) => Delegations::<T>::iter_from_key(last),
                None => Delegations::<T>::iter(),
            };
            let mut cursor: Option<T::AccountId> = None;
            let mut more = false;
            let mut doomed: Vec<(T::AccountId, Delegation<T::AccountId>)> = Vec::new();
            for (examined, (delegator, delegation)) in iter.enumerate() {
                if examined as u32 >= max {
                    more = true;
                    break;
                }
                cursor = Some(delegator.clone());
                if &delegation.delegate_id == removed {
                    doomed.push((delegator, delegation));
                }
            }
            for (delegator, delegation) in doomed {
                Delegations::<T>::remove(&delegator);
                DelegatedStake::<T>::mutate(removed, |total| {
                    *total = total.saturating_sub(delegation.amount);
                });
                let _ = Self::queue_unbond(&delegator, delegation.amount);
            }
            (more, cursor)
        }

        fn queued_cleanup_cursor(removed: &T::AccountId) -> Option<T::AccountId> {
            DelegationCleanupPending::<T>::get()
                .iter()
                .find(|(candidate, _)| candidate == removed)
                .and_then(|(_, cursor)| cursor.clone())
        }

        fn has_pending_cleanup(who: &T::AccountId) -> bool {
            DelegationCleanupPending::<T>::get()
                .iter()
                .any(|(candidate, _)| candidate == who)
                || DelegationCleanupOverflow::<T>::contains_key(who)
        }

        fn finish_cleanup(removed: &T::AccountId) {
            DelegatedStake::<T>::remove(removed);
            Self::clear_cleanup_pending(removed);
            DelegationCleanupOverflow::<T>::remove(removed);
        }

        /// Advance one bounded batch. `overflow_ok` persists leftovers to
        /// [`DelegationCleanupOverflow`] instead of returning `CleanupQueueFull`
        /// (slash path: the candidate is already gone).
        fn continue_cleanup(
            removed: &T::AccountId,
            resume: Option<T::AccountId>,
            overflow_ok: bool,
        ) -> DispatchResult {
            let (more, cursor) = Self::clear_delegations_batch(removed, resume);
            if !more {
                Self::finish_cleanup(removed);
                return Ok(());
            }
            if Self::upsert_cleanup_pending(removed, cursor.clone()).is_ok() {
                DelegationCleanupOverflow::<T>::remove(removed);
                return Ok(());
            }
            if overflow_ok {
                DelegationCleanupOverflow::<T>::insert(removed, cursor);
                return Ok(());
            }
            Err(Error::<T>::CleanupQueueFull.into())
        }

        /// Queue-bounded cleanup for a candidate leaving candidacy. Returns
        /// `Err(CleanupQueueFull)` when leftovers can't be queued (the caller
        /// must then roll back via `#[transactional]`); the permissionless
        /// `crank_delegation_cleanup` finishes queued leftovers.
        fn clear_delegations_for(removed: &T::AccountId) -> DispatchResult {
            let resume = Self::queued_cleanup_cursor(removed);
            Self::continue_cleanup(removed, resume, false)
        }

        /// Slash eviction: one bounded batch, then the regular queue if there
        /// is room, otherwise the durable overflow map. Never scans the whole
        /// `Delegations` map in this call (Codex P1).
        fn clear_delegations_for_slash(removed: &T::AccountId) {
            let resume = match DelegationCleanupOverflow::<T>::get(removed) {
                Some(cursor) => cursor,
                None => Self::queued_cleanup_cursor(removed),
            };
            let _ = Self::continue_cleanup(removed, resume, true);
        }

        fn upsert_cleanup_pending(
            removed: &T::AccountId,
            cursor: Option<T::AccountId>,
        ) -> DispatchResult {
            DelegationCleanupPending::<T>::mutate(|queue| {
                if let Some(entry) = queue.iter_mut().find(|(candidate, _)| candidate == removed) {
                    entry.1 = cursor;
                    Ok(())
                } else {
                    queue
                        .try_push((removed.clone(), cursor))
                        .map_err(|_| Error::<T>::CleanupQueueFull.into())
                }
            })
        }

        fn clear_cleanup_pending(removed: &T::AccountId) {
            DelegationCleanupPending::<T>::mutate(|queue| {
                queue.retain(|(candidate, _)| candidate != removed);
            });
        }

        /// Plan the validator set for `session`: elect over keyed candidates.
        /// Returns `None` (keep the previous set) when no keyed candidate
        /// exists — pallet-session must never receive an empty set.
        pub fn plan_new_session(session: u32) -> Option<Vec<T::AccountId>> {
            let planned = Self::plan_election();
            if planned.is_none() {
                Self::deposit_event(Event::ElectionSkippedEmptySet { session });
            }
            planned
        }

        /// Elect over keyed candidates and store the result as the planned
        /// set. Returns `None` (keep the previous set) when no keyed
        /// candidate exists. Shared by the session-driven planner, the manual
        /// `run_election` extrinsic and genesis so every election applies the
        /// same `SessionKeyRegistered` filter and keeps `ActiveDelegates` and
        /// `PlannedDelegates` from diverging.
        fn plan_election() -> Option<Vec<T::AccountId>> {
            use frame_support::traits::Contains;
            let candidates: Vec<_> = Self::effective_candidates()
                .into_iter()
                .filter(|candidate| T::SessionKeyRegistered::contains(&candidate.delegate_id))
                .collect();
            if candidates.is_empty() {
                return None;
            }
            let delegate_ids = elect_delegates(&candidates, T::MaxActiveDelegates::get() as usize)
                .into_iter()
                .map(|candidate| candidate.delegate_id)
                .collect::<Vec<_>>();
            let planned =
                BoundedVec::<T::AccountId, T::MaxActiveDelegates>::truncate_from(delegate_ids);
            let ids = planned.to_vec();
            PlannedDelegates::<T>::put(planned);
            Some(ids)
        }

        /// Activate a session: promote the planned set, advance the epoch
        /// counter (epoch == session index) and notify observers.
        pub fn do_start_session(session: u32) {
            if let Some(planned) = PlannedDelegates::<T>::take() {
                let delegate_count = planned.len() as u32;
                ActiveDelegates::<T>::put(planned);
                let round = ElectionRound::<T>::get().saturating_add(1);
                ElectionRound::<T>::put(round);
                Self::deposit_event(Event::ElectionExecuted {
                    round,
                    delegate_count,
                });
            }
            CurrentEpoch::<T>::put(session);
            EpochStartBlock::<T>::put(<frame_system::Pallet<T>>::block_number());
            T::EpochObservers::on_new_epoch(session);
            Self::deposit_event(Event::EpochChanged { epoch: session });
        }

        /// Slash `fraction` of the offender's reserved stake (bond, delegated
        /// self-stake and unbonding chunks) and evict them from candidacy.
        pub fn slash_offender(offender: &T::AccountId, fraction: sp_runtime::Perbill) {
            let mut slashable: u128 = 0;
            if let Some(candidate) = Candidates::<T>::get(offender) {
                slashable = slashable.saturating_add(candidate.stake);
            }
            for (amount, _) in UnbondingQueue::<T>::get(offender).iter() {
                slashable = slashable.saturating_add(*amount);
            }
            // Codex P2: the offender's reserved balance also backs any
            // delegation it placed with another candidate. Include that in the
            // slash base so the proportional reduction of `Delegations` /
            // `DelegatedStake` below is covered by the actual `slash_reserved`
            // — otherwise the delegate's tracked stake would be written down
            // by funds that were never slashed, stranding the difference.
            if let Some(delegation) = Delegations::<T>::get(offender) {
                slashable = slashable.saturating_add(delegation.amount);
            }
            let slash_amount = fraction * slashable;
            if slash_amount > 0 {
                let (_imbalance, remainder) =
                    T::StakeCurrency::slash_reserved(offender, slash_amount);
                let actual_slashed = slash_amount.saturating_sub(remainder);
                // Burn proportionally out of the unbonding chunks so a
                // withdrawn queue cannot release already-slashed funds.
                UnbondingQueue::<T>::mutate(offender, |chunks| {
                    for chunk in chunks.iter_mut() {
                        chunk.0 = chunk.0.saturating_sub(fraction * chunk.0);
                    }
                });
                if let Some(mut candidate) = Candidates::<T>::get(offender) {
                    candidate.stake = candidate.stake.saturating_sub(fraction * candidate.stake);
                    Candidates::<T>::insert(offender, candidate);
                }
                // The offender's reserved balance also backs any delegation it
                // placed. Keep the delegate's tracked effective stake (and the
                // delegation record) in sync with the slashed portion so
                // `DelegatedStake` cannot outlive the underlying reserve.
                if let Some(delegation) = Delegations::<T>::get(offender) {
                    let slashed = fraction * delegation.amount;
                    let remaining = delegation.amount.saturating_sub(slashed);
                    DelegatedStake::<T>::mutate(&delegation.delegate_id, |total| {
                        *total = total.saturating_sub(slashed);
                    });
                    if remaining == 0 {
                        Delegations::<T>::remove(offender);
                    } else {
                        Delegations::<T>::insert(
                            offender,
                            Delegation {
                                delegate_id: delegation.delegate_id,
                                amount: remaining,
                            },
                        );
                    }
                }
                if actual_slashed > 0 {
                    Self::deposit_event(Event::CandidateSlashed {
                        account: offender.clone(),
                        amount: actual_slashed,
                    });
                }
            }
            // Evict from candidacy: the offender leaves the set at the next
            // planning boundary. Remaining stake enters the unbonding queue.
            if let Some(candidate) = Candidates::<T>::take(offender) {
                CandidateCount::<T>::mutate(|count| *count = count.saturating_sub(1));
                let _ = Self::queue_unbond(offender, candidate.stake);
                // The slash has already applied and the candidate is gone.
                // One bounded batch now; leftovers go to the queue or the
                // durable overflow map for `crank_delegation_cleanup` (Codex P1).
                Self::clear_delegations_for_slash(offender);
                Self::deposit_event(Event::CandidateRemoved {
                    account: offender.clone(),
                });
            }
            // Also evict the offender from `PlannedDelegates` if already
            // scheduled for the upcoming session. Drop `PlannedDelegates` to
            // `None` if eviction would leave it empty so `do_start_session`
            // retains the current active set rather than installing an empty
            // validator list.
            PlannedDelegates::<T>::mutate(|maybe_planned| {
                if let Some(planned) = maybe_planned {
                    planned.retain(|delegate| delegate != offender);
                    if planned.is_empty() {
                        *maybe_planned = None;
                    }
                }
            });
        }
    }
}

/// The DPoS election is pallet-session's validator-set source: session N+1's
/// set is planned while session N ends, and Aura + GRANDPA rotate atomically
/// at the session boundary.
impl<T: pallet::Config> pallet_session::SessionManager<T::AccountId> for pallet::Pallet<T> {
    fn new_session(new_index: u32) -> Option<alloc::vec::Vec<T::AccountId>> {
        pallet::Pallet::<T>::plan_new_session(new_index)
    }
    fn start_session(start_index: u32) {
        pallet::Pallet::<T>::do_start_session(start_index)
    }
    fn end_session(_end_index: u32) {}
}

/// Historical variant with unit identification: key-ownership proofs only
/// need membership, and the slashable amount is looked up from `Candidates`
/// at offence time.
impl<T: pallet::Config> pallet_session::historical::SessionManager<T::AccountId, ()>
    for pallet::Pallet<T>
{
    fn new_session(new_index: u32) -> Option<alloc::vec::Vec<(T::AccountId, ())>> {
        pallet::Pallet::<T>::plan_new_session(new_index)
            .map(|validators| validators.into_iter().map(|v| (v, ())).collect())
    }
    fn start_session(start_index: u32) {
        pallet::Pallet::<T>::do_start_session(start_index)
    }
    fn end_session(_end_index: u32) {}
}

/// Offence sink for GRANDPA equivocations (reported through pallet-grandpa's
/// standard path): slash the candidate bond and evict the offender.
impl<T: pallet::Config>
    sp_staking::offence::OnOffenceHandler<
        T::AccountId,
        pallet_session::historical::IdentificationTuple<T>,
        frame_support::weights::Weight,
    > for pallet::Pallet<T>
where
    T: pallet_session::historical::Config<FullIdentification = ()>,
    T: pallet_session::Config<ValidatorId = <T as frame_system::Config>::AccountId>,
{
    fn on_offence(
        offenders: &[sp_staking::offence::OffenceDetails<
            T::AccountId,
            pallet_session::historical::IdentificationTuple<T>,
        >],
        slash_fraction: &[sp_runtime::Perbill],
        _slash_session: u32,
    ) -> frame_support::weights::Weight {
        for (details, fraction) in offenders.iter().zip(slash_fraction.iter()) {
            let (offender, ()) = &details.offender;
            pallet::Pallet::<T>::slash_offender(offender, *fraction);
        }
        let n = offenders.len() as u64;
        // Each offender that was a candidate may run a full cleanup batch
        // (Codex P1). Charge that bound once per offender plus the slash
        // bookkeeping.
        <T as pallet::Config>::WeightInfo::crank_delegation_cleanup(
            <T as pallet::Config>::MaxDelegationsPerCleanup::get(),
        )
        .saturating_mul(n)
        .saturating_add(frame_support::weights::Weight::from_parts(
            10_000_u64.saturating_mul(n),
            0,
        ))
    }
}
