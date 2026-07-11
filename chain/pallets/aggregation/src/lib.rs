//! # FLChain aggregation pallet (M2: on-chain round state machine)
//!
//! Moves the aggregation-round lifecycle from the aggregator's Python memory
//! onto the chain. Each V2 (sketch-profile) task runs an explicit per-round
//! state machine with per-phase deadlines, a permissionless timeout crank,
//! deterministic leader election over the bonded-aggregator registry, and
//! bounded, non-overwriting attempt history.
//!
//! Design decisions (see docs/COMPAT.md for the interface deltas):
//!
//! * **Bond custody stays in task-registry.** `AggregatorBonds` /
//!   `AggregatorList` / `bond_aggregator` (and the `AGGREGATOR_RESERVE_ID`
//!   named reserve) remain in `flchain-task-registry`: the rewards pallet
//!   reads `flchain_task_registry::AggregatorBonds` for its bonded-aggregator
//!   gate and its mock implements the task-registry `Config`, so moving the
//!   bonds wholesale would ripple through a crate this milestone must not
//!   touch. This pallet consumes them through the
//!   `flchain_task_registry::Config` supertrait — the same pattern fl-pow
//!   already uses for task data.
//! * **Round anchoring migrated here.** `RoundRecords`, `RoundLeaderRotation`,
//!   `TaskEpochStartedAt`, `record_round`, `rotate_aggregator` and
//!   `selected_aggregator` were DELETED from task-registry (testnet reset, no
//!   storage migration). `record_round` is superseded by `propose_aggregate`
//!   + `finalize_unattested`; `rotate_aggregator` is superseded by the
//!   timeout crank (`crank_round`), which bumps `attempt` and thereby rotates
//!   the leader deterministically.
//! * **Round cadence** is a per-task storage value (`RoundInterval`,
//!   settable by the task creator or Root, defaulting to
//!   `Config::DefaultRoundIntervalBlocks`) instead of a new `SketchConfig`
//!   field: extending `SketchConfig` would change the SCALE layout of every
//!   existing V2 task-creation call (Rust + Python encoders), while a new
//!   OptionQuery map is purely additive.
//! * **V1 tasks keep the old path** (fl-pow `advance_task_epoch`); rounds
//!   here exist only for `VerificationProfile::V2Sketch` tasks. For V2 tasks
//!   a `Finalized` round drives `advance_task_epoch_unchecked` directly.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
mod tests;

mod types;

pub use pallet::*;
pub use types::{
    AggregateProposalData, AttemptRecordData, ROUND_CONTEXT_DOMAIN, RoundContext, RoundId,
    RoundOutcomeData, RoundPhase, RoundStateData,
};

use frame_support::BoundedVec;

/// Checkpoint-CID bound, shared with task-registry so existing off-chain CID
/// producers keep working unchanged.
pub type CidOf<T> = BoundedVec<u8, <T as flchain_task_registry::Config>::MaxCheckpointCidLen>;
pub type RoundStateOf<T> = RoundStateData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
    CidOf<T>,
>;
pub type AttemptRecordOf<T> = AttemptRecordData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
>;
pub type RoundOutcomeOf<T> = RoundOutcomeData<
    <T as frame_system::Config>::AccountId,
    frame_system::pallet_prelude::BlockNumberFor<T>,
    CidOf<T>,
>;
pub type AggregateProposalOf<T> = AggregateProposalData<CidOf<T>>;

#[frame_support::pallet]
pub mod pallet {
    use codec::Encode;
    use flchain_task_registry::{TaskId, TaskStatus, VerificationProfile};
    use frame_support::{pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_runtime::traits::{One, SaturatedConversion, Saturating, Zero};
    use sp_std::vec::Vec;

    use super::{
        AggregateProposalOf, AttemptRecordOf, CidOf, RoundContext, RoundId, RoundOutcomeOf,
        RoundPhase, RoundStateData, RoundStateOf,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        /// FL application-protocol version (the runtime's
        /// `FL_PROTOCOL_VERSION`), bound into every `RoundContext`.
        #[pallet::constant]
        type FlProtocolVersion: Get<u32>;

        /// Maximum attempts per round before the round is `Closed`. Also the
        /// bound of the per-round attempt-history vector.
        #[pallet::constant]
        type MaxAttemptsPerRound: Get<u32>;

        /// Blocks a round attempt gets in each live phase before the
        /// permissionless crank may time it out. Every successful phase
        /// transition resets the deadline to `now + PhaseTimeoutBlocks`.
        #[pallet::constant]
        type PhaseTimeoutBlocks: Get<u32>;

        /// Default `target_round_interval_blocks` between one round reaching
        /// a terminal phase and the next round opening, when the task has no
        /// per-task override in [`RoundInterval`].
        #[pallet::constant]
        type DefaultRoundIntervalBlocks: Get<u32>;

        /// Rounds that must pass beyond a terminal round before its outcome
        /// and attempt history may be pruned permissionlessly.
        #[pallet::constant]
        type RetentionRounds: Get<u32>;

        /// Whether `finalize_unattested` is available (genesis-overridable
        /// via [`AllowUnattested`]). TEMPORARY Phase-2 bridge: Phase 4
        /// replaces it with verifier-committee attestation. Must be `false`
        /// on production chains.
        #[pallet::constant]
        type AllowUnattestedFinalize: Get<bool>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    /// Live (or most recent terminal) round state per task.
    #[pallet::storage]
    #[pallet::getter(fn rounds)]
    pub type Rounds<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, RoundStateOf<T>>;

    /// Failed attempts of each round, preserved (never overwritten) and
    /// bounded by `MaxAttemptsPerRound`.
    #[pallet::storage]
    #[pallet::getter(fn attempt_history)]
    pub type AttemptHistory<T: Config> = StorageDoubleMap<
        _,
        Blake2_128Concat,
        TaskId,
        Blake2_128Concat,
        RoundId,
        BoundedVec<AttemptRecordOf<T>, T::MaxAttemptsPerRound>,
        ValueQuery,
    >;

    /// Terminal record per round (`Finalized`/`Settled` with the winning
    /// proposal, or `Closed`). Pruned permissionlessly after the retention
    /// window.
    #[pallet::storage]
    #[pallet::getter(fn round_outcomes)]
    pub type RoundOutcomes<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, RoundId, RoundOutcomeOf<T>>;

    /// Canonical checkpoint pointer per task: (round that produced it, CID).
    /// Updated ONLY when a round reaches `Finalized`.
    #[pallet::storage]
    #[pallet::getter(fn canonical_checkpoint)]
    pub type CanonicalCheckpoint<T: Config> =
        StorageMap<_, Blake2_128Concat, TaskId, (RoundId, CidOf<T>)>;

    /// Task-epoch → finalized-round index: `(task_id, epoch) -> round_id`
    /// where `epoch` is the task training epoch the round aggregated (i.e.
    /// `task.epoch` at finalize time; the finalize advanced the task into
    /// `epoch + 1`). Written ONLY on `Finalized`; consumed by the rewards
    /// pallet's `RoundFinalizedProvider` settlement gate; removed when the
    /// producing round is pruned.
    #[pallet::storage]
    #[pallet::getter(fn finalized_epoch_rounds)]
    pub type FinalizedEpochRounds<T: Config> =
        StorageDoubleMap<_, Blake2_128Concat, TaskId, Blake2_128Concat, u32, RoundId>;

    /// Per-task round cadence override (`target_round_interval_blocks`).
    /// Absent ⇒ `Config::DefaultRoundIntervalBlocks`.
    #[pallet::storage]
    #[pallet::getter(fn round_interval)]
    pub type RoundInterval<T: Config> = StorageMap<_, Blake2_128Concat, TaskId, u32, OptionQuery>;

    #[pallet::type_value]
    pub fn DefaultAllowUnattested<T: Config>() -> bool {
        T::AllowUnattestedFinalize::get()
    }

    /// Whether this chain accepts `finalize_unattested`. Genesis-configurable
    /// (dev/local chains set `true`) so one runtime binary can serve both a
    /// permissive devnet and a strict production chain — the same pattern as
    /// fl-pow's `AllowDemoParams`.
    #[pallet::storage]
    #[pallet::getter(fn allow_unattested_finalize)]
    pub type AllowUnattested<T: Config> =
        StorageValue<_, bool, ValueQuery, DefaultAllowUnattested<T>>;

    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        /// Whether the chain accepts the Phase-2 `finalize_unattested`
        /// bridge. Dev/local chain specs set this `true`; production omits
        /// it so it defaults to `Config::AllowUnattestedFinalize`.
        pub allow_unattested_finalize: bool,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                allow_unattested_finalize: T::AllowUnattestedFinalize::get(),
                _config: Default::default(),
            }
        }
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            AllowUnattested::<T>::put(self.allow_unattested_finalize);
        }
    }

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// A new round attempt was opened (round 1, a retry, or a follow-up
        /// round after the cadence interval).
        RoundOpened {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
            phase_deadline: BlockNumberFor<T>,
        },
        CommitsClosed {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
        },
        SeedFinalized {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            seed: [u8; 32],
        },
        AggregateProposed {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            leader: T::AccountId,
        },
        /// The round finalized; the canonical checkpoint pointer was updated.
        RoundFinalized {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            unattested: bool,
        },
        RoundSettled {
            task_id: TaskId,
            round_id: RoundId,
        },
        /// A live attempt missed its phase deadline and was archived.
        RoundTimedOut {
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            reached_phase: RoundPhase,
        },
        /// A new attempt was opened after a timeout (leader rotated).
        RoundRetrying {
            task_id: TaskId,
            round_id: RoundId,
            new_attempt: u32,
            new_leader: T::AccountId,
        },
        /// The round exhausted its attempts and closed without an aggregate.
        RoundClosed {
            task_id: TaskId,
            round_id: RoundId,
            attempts: u32,
        },
        RoundPruned {
            task_id: TaskId,
            round_id: RoundId,
        },
        RoundIntervalSet {
            task_id: TaskId,
            interval_blocks: u32,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        /// The task does not exist in the task registry.
        TaskNotFound,
        /// Rounds run only while the task is `Assigned`.
        TaskNotAssignable,
        /// Rounds exist only for `V2Sketch` tasks; V1 tasks keep the legacy
        /// fl-pow epoch path.
        NotSketchTask,
        /// No bonded aggregators are registered; a leader cannot be elected.
        NoAggregators,
        /// No round state exists for this task.
        RoundNotFound,
        /// The referenced round outcome does not exist.
        RoundOutcomeNotFound,
        /// The call is not valid in the round's current phase (also rejects
        /// duplicate / replayed transition extrinsics).
        PhaseMismatch,
        /// Only the current attempt's leader may drive live transitions.
        NotRoundLeader,
        /// `crank_round` was called before the current phase deadline.
        DeadlineNotReached,
        /// The next round may only open `target_round_interval_blocks` after
        /// the previous round ended.
        IntervalNotElapsed,
        /// The checkpoint content id exceeds `MaxCheckpointCidLen`.
        CheckpointCidTooLong,
        /// `finalize_unattested` is disabled on this chain
        /// (production posture; Phase 4 attestation is the real path).
        UnattestedFinalizeDisabled,
        /// Settlement requires a `Finalized` round outcome.
        RoundNotFinalized,
        /// The round outcome was already settled.
        AlreadySettled,
        /// Pruning must wait for the retention window
        /// (`round_id + RetentionRounds <= current round`).
        RetentionNotElapsed,
        /// Only `Settled` or `Closed` rounds may be pruned.
        RoundNotPrunable,
        /// The current round may not be pruned.
        RoundStillCurrent,
        /// Round interval must be at least one block.
        InvalidInterval,
        /// Only the task creator (or Root) may set the round interval.
        NotTaskOwner,
        /// Round-id counter would overflow.
        RoundOverflow,
        /// Attempt-history buffer is full (should be unreachable: the round
        /// closes when `MaxAttemptsPerRound` is reached).
        TooManyAttempts,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Permissionless deadline crank. Performs exactly one transition:
        ///
        /// * no round yet + task `Assigned` (V2) → open Round 1;
        /// * live phase past its deadline → archive the attempt as
        ///   `TimedOut`, then either retry (new attempt, rotated leader) or
        ///   `Close` the round when `MaxAttemptsPerRound` is exhausted;
        /// * terminal round + cadence interval elapsed → open the next round.
        ///
        /// All gates are on-chain state, so no trust in the caller is
        /// required; duplicate cranks fail deterministically
        /// (`DeadlineNotReached` / `IntervalNotElapsed`).
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
        pub fn crank_round(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();

            let Some(state) = Rounds::<T>::get(task_id) else {
                // Round cadence entry point: auto-open Round 1 for Assigned
                // V2 tasks.
                return Self::open_round(task_id, 1, 1, now);
            };

            if state.phase.is_live() {
                ensure!(now > state.phase_deadline, Error::<T>::DeadlineNotReached);
                return Self::timeout_attempt(task_id, state, now);
            }

            // Terminal phase: open the next round once the cadence interval
            // has elapsed.
            let ended_at = state.ended_at.unwrap_or(state.phase_deadline);
            let interval: BlockNumberFor<T> = Self::round_interval_blocks(task_id).saturated_into();
            ensure!(
                now >= ended_at.saturating_add(interval),
                Error::<T>::IntervalNotElapsed
            );
            let next_round = state
                .round_id
                .checked_add(1)
                .ok_or(Error::<T>::RoundOverflow)?;
            Self::open_round(task_id, next_round, 1, now)
        }

        /// Leader-only: close the commitment window (`Open` → `CommitClosed`).
        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn close_commits(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            let (_, mut state) = Self::ensure_leader_in_phase(origin, task_id, RoundPhase::Open)?;
            Self::advance_phase(&mut state, RoundPhase::CommitClosed);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::CommitsClosed {
                task_id,
                round_id,
                attempt,
            });
            Ok(())
        }

        /// Leader-only: fix the round randomness
        /// (`CommitClosed` → `SeedFinalized`).
        ///
        /// The seed is derived from recent block hashes folded with the
        /// round-attempt domain.
        ///
        /// TODO(M2 follow-up): source the entropy from a finality-gated
        /// (GRANDPA-finalized) block hash instead of best-effort recent
        /// hashes; the runtime currently has no on-chain view of the
        /// finalized head, so a colluding string of block authors can bias
        /// this seed (same residual trust as fl-pow's audit entropy — see
        /// docs/CONSENSUS.md).
        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn finalize_seed(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            let (_, mut state) =
                Self::ensure_leader_in_phase(origin, task_id, RoundPhase::CommitClosed)?;
            let seed = Self::derive_round_seed(task_id, state.round_id, state.attempt);
            state.seed = Some(seed);
            Self::advance_phase(&mut state, RoundPhase::SeedFinalized);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::SeedFinalized {
                task_id,
                round_id,
                attempt,
                seed,
            });
            Ok(())
        }

        /// Leader-only: anchor the aggregate proposal
        /// (`SeedFinalized` → `Attesting`).
        ///
        /// Phase-2 note: `OpeningsVerified` and `AggregateProposed` are
        /// skipped until Phase 3 adds on-chain opening verification and
        /// Phase 4 separates proposal from attestation quorum; the enum
        /// variants are reserved so the SCALE layout will not change.
        ///
        /// This supersedes task-registry's `record_round`.
        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
        #[allow(clippy::too_many_arguments)]
        pub fn propose_aggregate(
            origin: OriginFor<T>,
            task_id: TaskId,
            participant_root: [u8; 32],
            transcript_root: [u8; 32],
            aggregate_sketch_hash: [u8; 32],
            checkpoint_cid: Vec<u8>,
            da_manifest_hash: [u8; 32],
        ) -> DispatchResult {
            let (leader, mut state) =
                Self::ensure_leader_in_phase(origin, task_id, RoundPhase::SeedFinalized)?;
            let cid: CidOf<T> = checkpoint_cid
                .try_into()
                .map_err(|_| Error::<T>::CheckpointCidTooLong)?;
            state.proposal = Some(AggregateProposalOf::<T> {
                participant_root,
                transcript_root,
                aggregate_sketch_hash,
                checkpoint_cid: cid,
                da_manifest_hash,
            });
            Self::advance_phase(&mut state, RoundPhase::Attesting);
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);
            Self::deposit_event(Event::AggregateProposed {
                task_id,
                round_id,
                attempt,
                leader,
            });
            Ok(())
        }

        /// TEMPORARY permissionless bridge (`Attesting` → `Finalized`) until
        /// Phase 4 lands verifier-committee attestation. Gated behind the
        /// genesis-configurable [`AllowUnattested`] flag — dev chains only.
        ///
        /// On `Finalized`:
        /// * the canonical checkpoint pointer is updated (the ONLY place it
        ///   ever is),
        /// * the round outcome is archived,
        /// * the task's training epoch is advanced (best-effort), replacing
        ///   the fl-pow `advance_task_epoch` path for V2 tasks.
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
        pub fn finalize_unattested(origin: OriginFor<T>, task_id: TaskId) -> DispatchResult {
            ensure_signed(origin)?;
            ensure!(
                AllowUnattested::<T>::get(),
                Error::<T>::UnattestedFinalizeDisabled
            );
            let mut state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(
                state.phase == RoundPhase::Attesting,
                Error::<T>::PhaseMismatch
            );
            let now = <frame_system::Pallet<T>>::block_number();
            let proposal = state.proposal.clone().ok_or(Error::<T>::PhaseMismatch)?;

            // The training epoch this round aggregated: task.epoch BEFORE the
            // epoch advance below. Recorded so rewards settlement can gate
            // epoch E's V2 contributions on "the round for epoch E is
            // Finalized" (see RoundFinalizedProvider in flchain-rewards).
            let task_epoch =
                flchain_task_registry::Pallet::<T>::tasks(task_id).map(|task| task.epoch);

            state.phase = RoundPhase::Finalized;
            state.ended_at = Some(now);

            // Canonical checkpoint pointer: updated ONLY on Finalized.
            CanonicalCheckpoint::<T>::insert(
                task_id,
                (state.round_id, proposal.checkpoint_cid.clone()),
            );
            if let Some(epoch) = task_epoch {
                FinalizedEpochRounds::<T>::insert(task_id, epoch, state.round_id);
            }
            RoundOutcomes::<T>::insert(
                task_id,
                state.round_id,
                RoundOutcomeOf::<T> {
                    round_id: state.round_id,
                    attempt: state.attempt,
                    leader: state.leader.clone(),
                    phase: RoundPhase::Finalized,
                    proposal: Some(proposal),
                    finalized_at: Some(now),
                    settled_at: None,
                    ended_at: now,
                    task_epoch,
                },
            );
            let (round_id, attempt) = (state.round_id, state.attempt);
            Rounds::<T>::insert(task_id, state);

            // Drive the training-epoch counter from the finalized round
            // (V2 path). Best-effort: a task completed mid-round must not
            // block finalization of the aggregate that was produced.
            let _ = flchain_task_registry::Pallet::<T>::advance_task_epoch_unchecked(task_id);

            Self::deposit_event(Event::RoundFinalized {
                task_id,
                round_id,
                attempt,
                unattested: true,
            });
            Ok(())
        }

        /// Permissionless bookkeeping: mark a `Finalized` round outcome as
        /// `Settled` (rewards for the round have been accounted; the
        /// retention clock for pruning starts from round distance, not from
        /// settlement time).
        #[pallet::call_index(5)]
        #[pallet::weight(Weight::from_parts(20_000, 0))]
        pub fn settle_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            ensure_signed(origin)?;
            let now = <frame_system::Pallet<T>>::block_number();
            RoundOutcomes::<T>::try_mutate(task_id, round_id, |maybe| -> DispatchResult {
                let outcome = maybe.as_mut().ok_or(Error::<T>::RoundOutcomeNotFound)?;
                ensure!(
                    outcome.phase == RoundPhase::Finalized,
                    Error::<T>::RoundNotFinalized
                );
                ensure!(outcome.settled_at.is_none(), Error::<T>::AlreadySettled);
                outcome.phase = RoundPhase::Settled;
                outcome.settled_at = Some(now);
                Ok(())
            })?;
            // Keep the live state's phase in sync when the settled round is
            // still the task's most recent round.
            Rounds::<T>::mutate(task_id, |maybe| {
                if let Some(state) = maybe {
                    if state.round_id == round_id && state.phase == RoundPhase::Finalized {
                        state.phase = RoundPhase::Settled;
                    }
                }
            });
            Self::deposit_event(Event::RoundSettled { task_id, round_id });
            Ok(())
        }

        /// Prune one old round's outcome + attempt history. Permissionless
        /// once the retention window elapsed (`round_id + RetentionRounds <=
        /// current round`); Root may prune earlier in emergencies. Only
        /// `Settled` or `Closed` rounds are prunable, and never the task's
        /// current round. The canonical checkpoint pointer holds its own CID
        /// copy and is unaffected.
        #[pallet::call_index(6)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
        pub fn prune_round(
            origin: OriginFor<T>,
            task_id: TaskId,
            round_id: RoundId,
        ) -> DispatchResult {
            let is_root = ensure_root(origin.clone()).is_ok();
            if !is_root {
                ensure_signed(origin)?;
            }
            let current = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(round_id != current.round_id, Error::<T>::RoundStillCurrent);
            let outcome =
                RoundOutcomes::<T>::get(task_id, round_id).ok_or(Error::<T>::RoundOutcomeNotFound)?;
            ensure!(
                matches!(outcome.phase, RoundPhase::Settled | RoundPhase::Closed),
                Error::<T>::RoundNotPrunable
            );
            if !is_root {
                ensure!(
                    round_id.saturating_add(T::RetentionRounds::get()) <= current.round_id,
                    Error::<T>::RetentionNotElapsed
                );
            }
            RoundOutcomes::<T>::remove(task_id, round_id);
            AttemptHistory::<T>::remove(task_id, round_id);
            if let Some(epoch) = outcome.task_epoch {
                FinalizedEpochRounds::<T>::remove(task_id, epoch);
            }
            Self::deposit_event(Event::RoundPruned { task_id, round_id });
            Ok(())
        }

        /// Set the task's round cadence (`target_round_interval_blocks`).
        /// Task creator or Root only.
        #[pallet::call_index(7)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn set_round_interval(
            origin: OriginFor<T>,
            task_id: TaskId,
            interval_blocks: u32,
        ) -> DispatchResult {
            if ensure_root(origin.clone()).is_err() {
                let who = ensure_signed(origin)?;
                let creator = flchain_task_registry::Pallet::<T>::task_creators(task_id)
                    .ok_or(Error::<T>::TaskNotFound)?;
                ensure!(who == creator, Error::<T>::NotTaskOwner);
            } else {
                ensure!(
                    flchain_task_registry::Pallet::<T>::tasks(task_id).is_some(),
                    Error::<T>::TaskNotFound
                );
            }
            ensure!(interval_blocks >= 1, Error::<T>::InvalidInterval);
            RoundInterval::<T>::insert(task_id, interval_blocks);
            Self::deposit_event(Event::RoundIntervalSet {
                task_id,
                interval_blocks,
            });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        /// Deterministic leader for (task, round, attempt): hash-based base
        /// index over the ordered bonded-aggregator registry, shifted by
        /// `attempt - 1` so every retry rotates to the next candidate.
        /// Replaces task-registry's `selected_aggregator` +
        /// `rotate_aggregator` (rotation is now the attempt bump).
        pub fn round_leader(
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
        ) -> Option<T::AccountId> {
            let list = flchain_task_registry::AggregatorList::<T>::get();
            if list.is_empty() {
                return None;
            }
            let seed = (b"FLCHAIN-AGG-LEADER-V2".as_slice(), task_id, round_id)
                .using_encoded(sp_io::hashing::blake2_256);
            let base = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
            let len = list.len() as u32;
            let index = base
                .wrapping_add(attempt.saturating_sub(1))
                .checked_rem(len)
                .unwrap_or(0) as usize;
            list.get(index).cloned()
        }

        /// Whether the aggregation round that aggregated training epoch
        /// `epoch` of `task_id` reached `Finalized` (or later `Settled`).
        /// Backs the rewards pallet's `RoundFinalizedProvider` settlement
        /// gate (wired in the runtime; no crate dependency in either
        /// direction).
        pub fn is_epoch_round_finalized(task_id: TaskId, epoch: u32) -> bool {
            FinalizedEpochRounds::<T>::contains_key(task_id, epoch)
        }

        /// Effective `target_round_interval_blocks` for a task.
        pub fn round_interval_blocks(task_id: TaskId) -> u32 {
            RoundInterval::<T>::get(task_id)
                .unwrap_or_else(T::DefaultRoundIntervalBlocks::get)
                .max(1)
        }

        /// Genesis hash as raw 32 bytes (domain separation across chains).
        pub fn genesis_hash_bytes() -> [u8; 32] {
            let hash = <frame_system::Pallet<T>>::block_hash(BlockNumberFor::<T>::zero());
            let bytes = hash.as_ref();
            let mut out = [0u8; 32];
            let len = bytes.len().min(32);
            out[..len].copy_from_slice(&bytes[..len]);
            out
        }

        /// Build the canonical [`RoundContext`] for the task's CURRENT round
        /// attempt and the given shard. `None` when the task or round does
        /// not exist. Exported for fl-pow / Python reuse (M3 binds worker
        /// submissions to this domain).
        pub fn round_context(task_id: TaskId, shard_id: u16) -> Option<RoundContext> {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)?;
            let state = Rounds::<T>::get(task_id)?;
            Some(RoundContext {
                protocol_version: T::FlProtocolVersion::get(),
                genesis_hash: Self::genesis_hash_bytes(),
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                shard_id,
                model_hash: task.model_hash,
                params_id: task
                    .sketch_config
                    .map(|config| config.params_id)
                    .unwrap_or_default(),
                verification_profile: task.verification_profile,
            })
        }

        /// Forward-only phase step within the live attempt: sets the new
        /// phase and resets the phase deadline.
        fn advance_phase(state: &mut RoundStateOf<T>, next: RoundPhase) {
            debug_assert!(state.phase.is_live() && (next.is_live() || next.is_terminal()));
            let now = <frame_system::Pallet<T>>::block_number();
            state.phase = next;
            state.phase_deadline =
                now.saturating_add(T::PhaseTimeoutBlocks::get().saturated_into());
        }

        /// Common gate for leader-driven transitions. Note the deadline is
        /// enforced lazily: until someone actually cranks the timeout, the
        /// leader may still make progress (crank and leader race; the first
        /// included extrinsic wins deterministically).
        fn ensure_leader_in_phase(
            origin: OriginFor<T>,
            task_id: TaskId,
            expected: RoundPhase,
        ) -> Result<(T::AccountId, RoundStateOf<T>), sp_runtime::DispatchError> {
            let who = ensure_signed(origin)?;
            let state = Rounds::<T>::get(task_id).ok_or(Error::<T>::RoundNotFound)?;
            ensure!(state.phase == expected, Error::<T>::PhaseMismatch);
            ensure!(who == state.leader, Error::<T>::NotRoundLeader);
            Ok((who, state))
        }

        /// Open a new round attempt with a fresh `Open` state and a leader
        /// snapshot. Used for round 1, retries and follow-up rounds.
        fn open_round(
            task_id: TaskId,
            round_id: RoundId,
            attempt: u32,
            now: BlockNumberFor<T>,
        ) -> DispatchResult {
            let task = flchain_task_registry::Pallet::<T>::tasks(task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            ensure!(
                task.status == TaskStatus::Assigned,
                Error::<T>::TaskNotAssignable
            );
            ensure!(
                task.verification_profile == VerificationProfile::V2Sketch,
                Error::<T>::NotSketchTask
            );
            let leader =
                Self::round_leader(task_id, round_id, attempt).ok_or(Error::<T>::NoAggregators)?;
            let deadline = now.saturating_add(T::PhaseTimeoutBlocks::get().saturated_into());
            Rounds::<T>::insert(
                task_id,
                RoundStateData {
                    round_id,
                    attempt,
                    phase: RoundPhase::Open,
                    leader: leader.clone(),
                    opened_at: now,
                    phase_deadline: deadline,
                    ended_at: None,
                    seed: None,
                    proposal: None,
                },
            );
            Self::deposit_event(Event::RoundOpened {
                task_id,
                round_id,
                attempt,
                leader,
                phase_deadline: deadline,
            });
            Ok(())
        }

        /// Archive a deadline-expired attempt as `TimedOut` (history is
        /// append-only, never overwritten), then either open the next
        /// attempt (`Retrying` semantics, leader rotated via the attempt
        /// bump) or close the round when attempts are exhausted.
        fn timeout_attempt(
            task_id: TaskId,
            state: RoundStateOf<T>,
            now: BlockNumberFor<T>,
        ) -> DispatchResult {
            AttemptHistory::<T>::try_mutate(task_id, state.round_id, |history| {
                history
                    .try_push(AttemptRecordOf::<T> {
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        reached_phase: state.phase,
                        final_phase: RoundPhase::TimedOut,
                        opened_at: state.opened_at,
                        closed_at: now,
                    })
                    .map_err(|_| Error::<T>::TooManyAttempts)
            })?;
            Self::deposit_event(Event::RoundTimedOut {
                task_id,
                round_id: state.round_id,
                attempt: state.attempt,
                reached_phase: state.phase,
            });

            if state.attempt >= T::MaxAttemptsPerRound::get() {
                // Attempts exhausted: the round closes without an aggregate.
                RoundOutcomes::<T>::insert(
                    task_id,
                    state.round_id,
                    RoundOutcomeOf::<T> {
                        round_id: state.round_id,
                        attempt: state.attempt,
                        leader: state.leader.clone(),
                        phase: RoundPhase::Closed,
                        proposal: None,
                        finalized_at: None,
                        settled_at: None,
                        ended_at: now,
                        // A Closed round never advanced an epoch.
                        task_epoch: None,
                    },
                );
                let mut closed = state;
                closed.phase = RoundPhase::Closed;
                closed.ended_at = Some(now);
                let (round_id, attempts) = (closed.round_id, closed.attempt);
                Rounds::<T>::insert(task_id, closed);
                Self::deposit_event(Event::RoundClosed {
                    task_id,
                    round_id,
                    attempts,
                });
                return Ok(());
            }

            // Retry: NEW attempt, fresh Open state, deterministically rotated
            // leader. Nothing of the failed attempt's progress is resumed —
            // a takeover leader restarts the pipeline (workers retransmit
            // idempotently; their commitments are already on chain).
            let next_attempt = state.attempt.saturating_add(1);
            Self::open_round(task_id, state.round_id, next_attempt, now)?;
            if let Some(new_state) = Rounds::<T>::get(task_id) {
                Self::deposit_event(Event::RoundRetrying {
                    task_id,
                    round_id: new_state.round_id,
                    new_attempt: new_state.attempt,
                    new_leader: new_state.leader,
                });
            }
            Ok(())
        }

        /// Best-effort round randomness: fold the parent hash and the two
        /// preceding block hashes with the round-attempt domain.
        ///
        /// TODO(M2 follow-up): replace with a finality-gated source once the
        /// runtime can observe the GRANDPA-finalized head (see
        /// `finalize_seed` docs).
        fn derive_round_seed(task_id: TaskId, round_id: RoundId, attempt: u32) -> [u8; 32] {
            let current = <frame_system::Pallet<T>>::block_number();
            let mut preimage: Vec<u8> = Vec::new();
            let mut height = current;
            for _ in 0..3u32 {
                height = height.saturating_sub(One::one());
                let hash = <frame_system::Pallet<T>>::block_hash(height);
                preimage.extend_from_slice(hash.as_ref());
            }
            (
                b"FLCHAIN-ROUND-SEED-V1".as_slice(),
                T::FlProtocolVersion::get(),
                task_id,
                round_id,
                attempt,
                preimage,
            )
                .using_encoded(sp_io::hashing::blake2_256)
        }
    }
}
