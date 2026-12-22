//! Bounded, identified-member compute governance. No token voting, general
//! RuntimeCall dispatch, Root proxy, or automatic production policy adoption.
#![cfg_attr(not(feature = "std"), no_std)]
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{pallet_prelude::*, traits::Contains};
use frame_system::pallet_prelude::*;
pub use pallet::*;
use scale_info::TypeInfo;
use sp_runtime::traits::SaturatedConversion;
use sp_std::vec::Vec;

#[derive(
    Encode,
    Decode,
    DecodeWithMemTracking,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum Track {
    Ordinary,
    Treasury,
    Emergency,
    Recovery,
    Upgrade,
    Supply,
}
#[derive(
    Encode,
    Decode,
    DecodeWithMemTracking,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct TrackPolicy {
    pub threshold: u32,
    pub delay: u64,
    pub lifetime: u64,
}
pub trait GovernancePolicy {
    fn policy(track: Track) -> Option<TrackPolicy>;
}
pub struct AdoptedPolicy<T>(core::marker::PhantomData<T>);
impl<T: Config> GovernancePolicy for AdoptedPolicy<T> {
    fn policy(track: Track) -> Option<TrackPolicy> {
        AdoptedTrackPolicies::<T>::get(track)
    }
}
impl GovernancePolicy for () {
    fn policy(_: Track) -> Option<TrackPolicy> {
        None
    }
}

#[derive(
    Encode, Decode, DecodeWithMemTracking, Clone, PartialEq, Eq, Debug, TypeInfo, MaxEncodedLen,
)]
pub enum Action<AccountId> {
    /// Runtime must map only reviewed keys to parameters for NEW orders.
    NewOrderParameter {
        key: u16,
        value: u128,
    },
    Budget {
        pool: u8,
        year: u32,
        amount: u128,
    },
    Grant {
        id: [u8; 32],
        pool: u8,
        project: [u8; 32],
        beneficiary: AccountId,
        amount: u128,
        milestone: [u8; 32],
    },
    EmergencyPause {
        incident: [u8; 32],
        duration: u64,
    },
    /// Explicit stronger/delayed extension, separate from the fast safety track.
    ExtendEmergency {
        incident: [u8; 32],
        duration: u64,
    },
    /// Clears only this pallet's pause overlay; never enables baseline admission.
    Resume {
        incident: [u8; 32],
    },
    UpgradeReview {
        code_hash: [u8; 32],
        audit: [u8; 32],
        migration: [u8; 32],
        rollback: [u8; 32],
    },
    SupplyReview {
        policy_hash: [u8; 32],
        audit: [u8; 32],
        migration: [u8; 32],
        rollback: [u8; 32],
    },
    /// Distinct from review: runtime may activate ONLY the matching immutable,
    /// one-time fixed-supply policy via its explicit supply guard adapter.
    AdoptSupplyFreeze {
        policy_hash: [u8; 32],
        cap: u128,
        expected_current_issuance: u128,
        historical_minted_baseline: u128,
        audit: [u8; 32],
        migration: [u8; 32],
        rollback: [u8; 32],
    },
    /// Commercial review binds immutable job specification and actual paid fees.
    AttestCommercial {
        job: [u8; 32],
        spec_hash: [u8; 32],
        net_fee: u128,
        evidence: [u8; 32],
    },
    AllocateTeam {
        beneficiary: AccountId,
        amount: u128,
        evidence: [u8; 32],
    },
    AttestSession {
        session: u32,
        pool: u8,
        recipients: BoundedVec<(AccountId, u128), ConstU32<64>>,
        evidence: [u8; 32],
    },
    SealDeliveryPeriod {
        period: u32,
        jobs: BoundedVec<[u8; 32], ConstU32<64>>,
        budget: u128,
        evidence: [u8; 32],
    },
    ReconcileEconomicsCommitments {
        evidence: [u8; 32],
    },
    HaltRewards {
        incident: [u8; 32],
    },
    ResumeRewards {
        evidence: [u8; 32],
    },
}
impl<AccountId> Action<AccountId> {
    pub fn track(&self) -> Track {
        match self {
            Self::NewOrderParameter { .. } => Track::Ordinary,
            Self::Budget { .. }
            | Self::Grant { .. }
            | Self::AttestCommercial { .. }
            | Self::AllocateTeam { .. }
            | Self::AttestSession { .. }
            | Self::SealDeliveryPeriod { .. }
            | Self::ReconcileEconomicsCommitments { .. } => Track::Treasury,
            Self::EmergencyPause { .. } | Self::Resume { .. } => Track::Emergency,
            Self::HaltRewards { .. } => Track::Emergency,
            Self::ExtendEmergency { .. } | Self::ResumeRewards { .. } => Track::Recovery,
            Self::UpgradeReview { .. } => Track::Upgrade,
            Self::SupplyReview { .. } | Self::AdoptSupplyFreeze { .. } => Track::Supply,
        }
    }
}
/// Only a runtime-installed typed adapter can execute these bounded actions.
/// Implementations must preserve existing contract rights and never dispatch an
/// arbitrary user-supplied RuntimeCall or upgrade bytecode as Root.
pub trait GovernanceActions<AccountId> {
    /// Fresh genesis only, after validated governance storage is initialized.
    /// No dispatchable or migration can invoke this hook through this pallet.
    fn on_genesis() {}
    fn execute(proposal: [u8; 32], track: Track, action: &Action<AccountId>) -> DispatchResult;
    fn execute_upgrade(
        _proposal: [u8; 32],
        _action: &Action<AccountId>,
        _code: &[u8],
    ) -> DispatchResult {
        Err(DispatchError::Other(
            "compute governance upgrade adapter disabled",
        ))
    }
    /// Related parties known from adopted project/operator records, snapshotted
    /// together with explicitly disclosed conflicts. Hidden control is not proved.
    fn related_parties(_action: &Action<AccountId>) -> Result<Vec<AccountId>, DispatchError> {
        Ok(Vec::new())
    }
    /// Conservative runtime-specific bound for evidence/related-party reads.
    fn review_weight(_action: &Action<AccountId>) -> Weight {
        Weight::zero()
    }
}
impl<AccountId> GovernanceActions<AccountId> for () {
    fn execute(_: [u8; 32], _: Track, _: &Action<AccountId>) -> DispatchResult {
        Err(DispatchError::Other(
            "compute governance action adapter disabled",
        ))
    }
}
#[derive(
    Encode,
    Decode,
    DecodeWithMemTracking,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Debug,
    TypeInfo,
    MaxEncodedLen,
)]
pub enum Status {
    Pending,
    Approved,
    Executed,
    Cancelled,
    Expired,
}
#[derive(Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen)]
#[scale_info(skip_type_params(MaxMembers))]
pub struct Proposal<AccountId, MaxMembers: Get<u32>> {
    pub proposer: AccountId,
    pub action: Action<AccountId>,
    pub track: Track,
    pub evidence: [u8; 32],
    pub payload_hash: [u8; 32],
    pub electorate: BoundedVec<AccountId, MaxMembers>,
    pub conflicts: BoundedVec<AccountId, MaxMembers>,
    pub approvals: BoundedVec<AccountId, MaxMembers>,
    pub policy: TrackPolicy,
    pub created_at: u64,
    pub expires_at: u64,
    pub enact_at: Option<u64>,
    pub max_pause: u64,
    pub status: Status,
}
#[frame_support::pallet]
pub mod pallet {
    use super::*;
    const STORAGE_VERSION: StorageVersion = StorageVersion::new(1);
    #[pallet::config]
    pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
        type Policy: GovernancePolicy;
        type ProtectedAccounts: Contains<Self::AccountId>;
        type ActionExecutor: GovernanceActions<Self::AccountId>;
        #[pallet::constant]
        type MaxMembers: Get<u32>;
        #[pallet::constant]
        type MaxActiveProposals: Get<u32>;
        #[pallet::constant]
        type MaxPauseBlocks: Get<u64>;
        #[pallet::constant]
        type MaxUpgradeBytes: Get<u32>;
    }
    #[pallet::pallet]
    #[pallet::storage_version(STORAGE_VERSION)]
    pub struct Pallet<T>(_);
    #[pallet::storage]
    #[pallet::getter(fn rewards_halted)]
    pub type RewardsHalted<T> = StorageValue<_, bool, ValueQuery>;

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_runtime_upgrade() -> Weight {
            if StorageVersion::get::<Pallet<T>>() < StorageVersion::new(1) {
                RewardsHalted::<T>::put(true);
                StorageVersion::new(1).put::<Pallet<T>>();
                log::info!(target: "runtime::compute-governance", "Rewards halted on storage upgrade to version 1");
                return T::DbWeight::get().reads_writes(1, 2);
            }
            T::DbWeight::get().reads(1)
        }
    }
    /// Genesis-only membership. Runtime replacement can change policy, but no
    /// signed member call can replace either council or existing proposal snapshots.
    #[pallet::storage]
    pub type GovernanceAuthorityActive<T> = StorageValue<_, bool, ValueQuery>;
    #[pallet::storage]
    pub type AdoptedTrackPolicies<T> = StorageMap<_, Twox64Concat, Track, TrackPolicy>;
    #[pallet::storage]
    pub type CouncilMembers<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxMembers>, ValueQuery>;
    #[pallet::storage]
    pub type SafetyMembers<T: Config> =
        StorageValue<_, BoundedVec<T::AccountId, T::MaxMembers>, ValueQuery>;
    #[pallet::storage]
    pub type Proposals<T: Config> =
        StorageMap<_, Blake2_128Concat, [u8; 32], Proposal<T::AccountId, T::MaxMembers>>;
    #[pallet::storage]
    pub type ActiveByTrack<T> = StorageMap<_, Twox64Concat, Track, u32, ValueQuery>;
    #[pallet::storage]
    pub type ActiveProposals<T> = StorageValue<_, u32, ValueQuery>;
    #[pallet::storage]
    pub type NewWorkPauseUntil<T> = StorageValue<_, u64, ValueQuery>;
    /// Fast-track proposals cannot reset this clock, even with new incident IDs.
    #[pallet::storage]
    pub type EmergencyWindowStart<T> = StorageValue<_, u64>;
    #[pallet::storage]
    pub type EmergencyWindowCeiling<T> = StorageValue<_, u64>;
    #[pallet::storage]
    pub type ActiveIncident<T> = StorageValue<_, [u8; 32]>;
    #[pallet::storage]
    pub type UpgradeReviews<T> = StorageMap<_, Blake2_128Concat, [u8; 32], [u8; 32]>;
    #[pallet::storage]
    pub type SupplyReviews<T> = StorageMap<_, Blake2_128Concat, [u8; 32], [u8; 32]>;
    #[pallet::storage]
    pub type SupplyFreezeApprovals<T> = StorageMap<_, Blake2_128Concat, [u8; 32], [u8; 32]>;
    #[pallet::genesis_config]
    pub struct GenesisConfig<T: Config> {
        #[serde(default)]
        pub rewards_halted: bool,
        pub track_policies: Vec<(Track, TrackPolicy)>,
        pub council_members: Vec<T::AccountId>,
        pub safety_members: Vec<T::AccountId>,
    }
    impl<T: Config> Default for GenesisConfig<T> {
        fn default() -> Self {
            Self {
                rewards_halted: false,
                track_policies: Vec::new(),
                council_members: Vec::new(),
                safety_members: Vec::new(),
            }
        }
    }
    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            RewardsHalted::<T>::put(self.rewards_halted);
            let has_members = !self.council_members.is_empty() || !self.safety_members.is_empty();
            assert!(
                has_members != self.track_policies.is_empty(),
                "compute governance members and policies must activate together"
            );
            if !self.council_members.is_empty() {
                assert!(
                    self.track_policies
                        .iter()
                        .any(|(t, _)| *t != Track::Emergency),
                    "council requires an adopted track"
                );
            }
            if !self.safety_members.is_empty() {
                assert!(
                    self.track_policies
                        .iter()
                        .any(|(t, _)| *t == Track::Emergency),
                    "safety council requires emergency policy"
                );
            }
            if self
                .track_policies
                .iter()
                .any(|(t, _)| *t == Track::Emergency)
            {
                assert!(
                    self.track_policies
                        .iter()
                        .any(|(t, _)| *t == Track::Recovery),
                    "emergency track requires recovery policy"
                );
            }

            assert!(
                self.track_policies.len() <= 6,
                "compute governance track bound"
            );
            for (i, (track, policy)) in self.track_policies.iter().enumerate() {
                assert!(
                    !self.track_policies[..i].iter().any(|(t, _)| t == track),
                    "duplicate compute governance track"
                );
                assert!(
                    policy.threshold >= 2
                        && policy.lifetime > policy.delay
                        && (*track == Track::Emergency || policy.delay > 0),
                    "invalid compute governance track policy"
                );
                if matches!(track, Track::Recovery | Track::Upgrade | Track::Supply) {
                    let ordinary = self
                        .track_policies
                        .iter()
                        .find_map(|(t, p)| if *t == Track::Ordinary { Some(p) } else { None })
                        .expect("major tracks require ordinary policy");
                    assert!(
                        policy.threshold > ordinary.threshold && policy.delay > ordinary.delay,
                        "major compute governance track must be stricter"
                    );
                }
                let members = if *track == Track::Emergency {
                    &self.safety_members
                } else {
                    &self.council_members
                };
                assert!(
                    u32::try_from(members.len()).unwrap_or(u32::MAX)
                        >= policy.threshold.checked_add(2).expect("threshold bound"),
                    "compute governance track requires proposer, approvers and distinct executor"
                );
                AdoptedTrackPolicies::<T>::insert(track, policy);
            }

            for members in [&self.council_members, &self.safety_members] {
                assert!(
                    members.len() <= T::MaxMembers::get() as usize,
                    "compute governance member bound"
                );
                for (i, who) in members.iter().enumerate() {
                    assert!(
                        !T::ProtectedAccounts::contains(who),
                        "protected compute budget account cannot govern"
                    );
                    assert!(
                        !members[..i].contains(who),
                        "duplicate compute governance member"
                    );
                }
            }
            for who in &self.council_members {
                assert!(
                    !self.safety_members.contains(who),
                    "council and safety members must be disjoint"
                );
            }
            GovernanceAuthorityActive::<T>::put(!self.track_policies.is_empty());
            CouncilMembers::<T>::put(
                BoundedVec::<_, T::MaxMembers>::try_from(self.council_members.clone())
                    .expect("validated member bound"),
            );
            SafetyMembers::<T>::put(
                BoundedVec::<_, T::MaxMembers>::try_from(self.safety_members.clone())
                    .expect("validated member bound"),
            );
            T::ActionExecutor::on_genesis();
        }
    }
    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        Proposed {
            id: [u8; 32],
            proposer: T::AccountId,
            track: Track,
            payload_hash: [u8; 32],
            expires_at: u64,
        },
        ApprovedBy {
            id: [u8; 32],
            member: T::AccountId,
        },
        Ready {
            id: [u8; 32],
            enact_at: u64,
        },
        Executed {
            id: [u8; 32],
            executor: T::AccountId,
        },
        Cancelled {
            id: [u8; 32],
            reason: [u8; 32],
        },
        Expired {
            id: [u8; 32],
        },
        EmergencyOverlay {
            incident: [u8; 32],
            until: u64,
            extended: bool,
        },
        EmergencyResumed {
            incident: [u8; 32],
        },
        UpgradeReviewApproved {
            code_hash: [u8; 32],
            proposal: [u8; 32],
        },
        SupplyReviewApproved {
            policy_hash: [u8; 32],
            proposal: [u8; 32],
        },
        SupplyFreezeApproved {
            policy_hash: [u8; 32],
            proposal: [u8; 32],
        },
        RewardsHalted {
            incident: [u8; 32],
        },
        RewardsResumed {
            evidence: [u8; 32],
        },
    }
    #[pallet::error]
    pub enum Error<T> {
        Disabled,
        InvalidPolicy,
        InvalidEvidence,
        Duplicate,
        Missing,
        TooMany,
        NotMember,
        ConflictOfInterest,
        SeparationRequired,
        NotPending,
        NotApproved,
        TooEarly,
        Expired,
        Overflow,
        InvalidPause,
        WrongIncident,
        MissingPreimage,
        WrongPreimage,
        ActionTooHeavy,
        InvalidRewardState,
    }
    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(400_000_000, 160_000).saturating_add(T::ActionExecutor::review_weight(action)))]
        pub fn propose(
            origin: OriginFor<T>,
            id: [u8; 32],
            action: Action<T::AccountId>,
            evidence: [u8; 32],
            declared_conflicts: BoundedVec<T::AccountId, T::MaxMembers>,
        ) -> DispatchResult {
            let proposer = ensure_signed(origin)?;
            ensure!(!Proposals::<T>::contains_key(id), Error::<T>::Duplicate);
            ensure!(
                id != [0; 32] && evidence != [0; 32],
                Error::<T>::InvalidEvidence
            );
            let track = action.track();
            let policy = T::Policy::policy(track).ok_or(Error::<T>::Disabled)?;
            ensure!(
                policy.threshold >= 2
                    && policy.lifetime > policy.delay
                    && (track == Track::Emergency || policy.delay > 0),
                Error::<T>::InvalidPolicy
            );
            if matches!(track, Track::Upgrade | Track::Supply | Track::Recovery) {
                let ordinary =
                    T::Policy::policy(Track::Ordinary).ok_or(Error::<T>::InvalidPolicy)?;
                ensure!(
                    policy.threshold > ordinary.threshold && policy.delay > ordinary.delay,
                    Error::<T>::InvalidPolicy
                );
            }
            Self::validate_action(&action)?;
            let limits = T::BlockWeights::get();
            let normal = limits.get(frame_support::dispatch::DispatchClass::Normal);
            let maximum = normal
                .max_extrinsic
                .or(normal.max_total)
                .unwrap_or(limits.max_block);
            ensure!(
                Self::action_execution_weight(&action).all_lte(maximum),
                Error::<T>::ActionTooHeavy
            );
            let members = if track == Track::Emergency {
                SafetyMembers::<T>::get()
            } else {
                CouncilMembers::<T>::get()
            };
            let mut conflicts = declared_conflicts.into_inner();
            match &action {
                Action::Grant { beneficiary, .. } | Action::AllocateTeam { beneficiary, .. } => {
                    if members.contains(beneficiary) && !conflicts.contains(beneficiary) {
                        conflicts.push(beneficiary.clone());
                    }
                }
                Action::AttestSession { recipients, .. } => {
                    for (beneficiary, _) in recipients {
                        if members.contains(beneficiary) && !conflicts.contains(beneficiary) {
                            conflicts.push(beneficiary.clone());
                        }
                    }
                }
                _ => {}
            }
            for who in T::ActionExecutor::related_parties(&action)? {
                if members.contains(&who) && !conflicts.contains(&who) {
                    conflicts.push(who);
                }
            }
            let conflicts: BoundedVec<_, T::MaxMembers> =
                conflicts.try_into().map_err(|_| Error::<T>::TooMany)?;
            ensure!(members.contains(&proposer), Error::<T>::NotMember);
            ensure!(
                !T::ProtectedAccounts::contains(&proposer) && !conflicts.contains(&proposer),
                Error::<T>::ConflictOfInterest
            );
            let electorate: BoundedVec<_, T::MaxMembers> = members
                .into_iter()
                .filter(|who| !T::ProtectedAccounts::contains(who) && !conflicts.contains(who))
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| Error::<T>::TooMany)?;
            ensure!(
                (electorate.len().saturating_sub(1)) as u32 >= policy.threshold,
                Error::<T>::InvalidPolicy
            );
            let now = Self::now();
            let expires_at = now
                .checked_add(policy.lifetime)
                .ok_or(Error::<T>::Overflow)?;
            let active = ActiveProposals::<T>::get()
                .checked_add(1)
                .ok_or(Error::<T>::Overflow)?;
            let track_active = ActiveByTrack::<T>::get(track)
                .checked_add(1)
                .ok_or(Error::<T>::Overflow)?;
            ensure!(
                track_active <= T::MaxActiveProposals::get(),
                Error::<T>::TooMany
            );
            let payload_hash = sp_io::hashing::blake2_256(
                &(
                    b"FLCHAIN_COMPUTE_GOVERNANCE_V1",
                    &proposer,
                    &action,
                    evidence,
                    &conflicts,
                    &electorate,
                    policy,
                    T::MaxPauseBlocks::get(),
                )
                    .encode(),
            );
            Proposals::<T>::insert(
                id,
                Proposal {
                    proposer: proposer.clone(),
                    action,
                    track,
                    evidence,
                    payload_hash,
                    electorate,
                    conflicts,
                    approvals: BoundedVec::default(),
                    policy,
                    created_at: now,
                    expires_at,
                    enact_at: None,
                    max_pause: T::MaxPauseBlocks::get(),
                    status: Status::Pending,
                },
            );
            ActiveProposals::<T>::put(active);
            ActiveByTrack::<T>::insert(track, track_active);
            Self::deposit_event(Event::Proposed {
                id,
                proposer,
                track,
                payload_hash,
                expires_at,
            });
            Ok(())
        }
        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(25_000_000, 12_000))]
        pub fn approve(origin: OriginFor<T>, id: [u8; 32]) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut p = Proposals::<T>::get(id).ok_or(Error::<T>::Missing)?;
            ensure!(p.status == Status::Pending, Error::<T>::NotPending);
            ensure!(Self::now() < p.expires_at, Error::<T>::Expired);
            ensure!(who != p.proposer, Error::<T>::SeparationRequired);
            ensure!(
                !T::ProtectedAccounts::contains(&who) && !p.conflicts.contains(&who),
                Error::<T>::ConflictOfInterest
            );
            ensure!(p.electorate.contains(&who), Error::<T>::NotMember);
            ensure!(!p.approvals.contains(&who), Error::<T>::Duplicate);
            let count = p
                .approvals
                .len()
                .checked_add(1)
                .ok_or(Error::<T>::Overflow)?;
            if count as u32 >= p.policy.threshold {
                let enact = Self::now()
                    .checked_add(p.policy.delay)
                    .ok_or(Error::<T>::Overflow)?;
                ensure!(enact < p.expires_at, Error::<T>::Expired);
                p.enact_at = Some(enact);
                p.status = Status::Approved;
            }
            p.approvals
                .try_push(who.clone())
                .map_err(|_| Error::<T>::TooMany)?;
            if let Some(enact_at) = p.enact_at {
                Self::deposit_event(Event::Ready { id, enact_at });
            }
            Proposals::<T>::insert(id, p);
            Self::deposit_event(Event::ApprovedBy { id, member: who });
            Ok(())
        }
        #[pallet::call_index(2)]
        #[pallet::weight(Pallet::<T>::execution_weight(id))]
        #[frame_support::transactional]
        pub fn execute(origin: OriginFor<T>, id: [u8; 32]) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::execute_proposal(who, id, None)
        }
        /// Upgrade bytes are carried only at final execution; no unbounded
        /// free preimage storage and no call supplied by the proposer.
        #[pallet::call_index(5)]
        #[pallet::weight((
            Weight::from_parts(250_000_000, 32_000)
                .saturating_add(T::DbWeight::get().reads_writes(8, 6))
                .saturating_add(Weight::from_parts(2_000, 1).saturating_mul(code.len() as u64)),
            DispatchClass::Operational,
        ))]
        #[frame_support::transactional]
        pub fn execute_with_preimage(
            origin: OriginFor<T>,
            id: [u8; 32],
            code: BoundedVec<u8, T::MaxUpgradeBytes>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::execute_proposal(who, id, Some(&code))
        }
        /// A proposer can withdraw only an unapproved proposal. An already
        /// approved proposal cannot be silently vetoed by its original sponsor.
        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(20_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn cancel(origin: OriginFor<T>, id: [u8; 32], reason: [u8; 32]) -> DispatchResult {
            let who = ensure_signed(origin)?;
            let mut p = Proposals::<T>::get(id).ok_or(Error::<T>::Missing)?;
            ensure!(who == p.proposer, Error::<T>::NotMember);
            ensure!(p.status == Status::Pending, Error::<T>::NotPending);
            ensure!(Self::now() < p.expires_at, Error::<T>::Expired);
            ensure!(reason != [0; 32], Error::<T>::InvalidEvidence);
            p.status = Status::Cancelled;
            ActiveByTrack::<T>::try_mutate(p.track, |n| -> DispatchResult {
                *n = n.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Proposals::<T>::insert(id, p);
            ActiveProposals::<T>::try_mutate(|n| -> DispatchResult {
                *n = n.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Self::deposit_event(Event::Cancelled { id, reason });
            Ok(())
        }
        #[pallet::call_index(4)]
        #[pallet::weight(Weight::from_parts(20_000_000, 8_000))]
        #[frame_support::transactional]
        pub fn expire(origin: OriginFor<T>, id: [u8; 32]) -> DispatchResult {
            ensure_signed(origin)?;
            let mut p = Proposals::<T>::get(id).ok_or(Error::<T>::Missing)?;
            ensure!(
                matches!(p.status, Status::Pending | Status::Approved),
                Error::<T>::NotPending
            );
            ensure!(Self::now() >= p.expires_at, Error::<T>::TooEarly);
            p.status = Status::Expired;
            ActiveByTrack::<T>::try_mutate(p.track, |n| -> DispatchResult {
                *n = n.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Proposals::<T>::insert(id, p);
            ActiveProposals::<T>::try_mutate(|n| -> DispatchResult {
                *n = n.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Self::deposit_event(Event::Expired { id });
            Ok(())
        }
    }
    impl<T: Config> Pallet<T> {
        pub fn execution_weight(id: &[u8; 32]) -> Weight {
            Proposals::<T>::get(id)
                .map(|p| Self::action_execution_weight(&p.action))
                .unwrap_or_else(|| {
                    Self::action_execution_weight(&Action::NewOrderParameter { key: 0, value: 0 })
                })
        }
        pub fn action_execution_weight(action: &Action<T::AccountId>) -> Weight {
            if matches!(
                action,
                Action::HaltRewards { .. } | Action::ResumeRewards { .. }
            ) {
                return Weight::from_parts(2_500_000_000, 600_000)
                    .saturating_add(T::DbWeight::get().reads_writes(2, 1))
                    .saturating_add(T::ActionExecutor::review_weight(action).saturating_mul(2));
            }
            let review = T::ActionExecutor::review_weight(action);
            // Execution rechecks parties, then the typed adapter validates the
            // same evidence before writing. Do not undercharge a nested scan.
            Weight::from_parts(2_500_000_000, 600_000)
                .saturating_add(T::DbWeight::get().reads(1))
                .saturating_add(review.saturating_mul(2))
        }
        fn execute_proposal(
            who: T::AccountId,
            id: [u8; 32],
            code: Option<&[u8]>,
        ) -> DispatchResult {
            let mut p = Proposals::<T>::get(id).ok_or(Error::<T>::Missing)?;
            ensure!(p.status == Status::Approved, Error::<T>::NotApproved);
            ensure!(Self::now() < p.expires_at, Error::<T>::Expired);
            ensure!(
                Self::now() >= p.enact_at.ok_or(Error::<T>::NotApproved)?,
                Error::<T>::TooEarly
            );
            ensure!(
                who != p.proposer && !p.approvals.contains(&who),
                Error::<T>::SeparationRequired
            );
            ensure!(
                !T::ProtectedAccounts::contains(&who)
                    && !T::ProtectedAccounts::contains(&p.proposer)
                    && !p.approvals.iter().any(T::ProtectedAccounts::contains)
                    && !p.conflicts.contains(&who),
                Error::<T>::ConflictOfInterest
            );
            // The cheap preimage entry must reject business actions before
            // their potentially larger evidence scan; it cannot be a low-weight
            // alternate route into a delivery-period review.
            ensure!(
                code.is_none() || matches!(&p.action, Action::UpgradeReview { .. }),
                Error::<T>::WrongPreimage
            );
            match &p.action {
                Action::Grant { beneficiary, .. } | Action::AllocateTeam { beneficiary, .. } => {
                    ensure!(
                        *beneficiary != p.proposer
                            && *beneficiary != who
                            && !p.approvals.contains(beneficiary),
                        Error::<T>::ConflictOfInterest
                    );
                }
                Action::AttestSession { recipients, .. } => {
                    for (beneficiary, _) in recipients {
                        ensure!(
                            *beneficiary != p.proposer
                                && *beneficiary != who
                                && !p.approvals.contains(beneficiary),
                            Error::<T>::ConflictOfInterest
                        );
                    }
                }
                _ => {}
            }
            // Related parties can become known after proposal creation. New
            // conflicts never acquire authority through an old snapshot.
            for party in T::ActionExecutor::related_parties(&p.action)? {
                ensure!(
                    party != p.proposer && party != who && !p.approvals.contains(&party),
                    Error::<T>::ConflictOfInterest
                );
            }
            match &p.action {
                Action::UpgradeReview { code_hash, .. } => {
                    let bytes = code.ok_or(Error::<T>::MissingPreimage)?;
                    ensure!(
                        sp_io::hashing::blake2_256(bytes) == *code_hash,
                        Error::<T>::WrongPreimage
                    );
                    T::ActionExecutor::execute_upgrade(id, &p.action, bytes)?;
                    Self::apply_internal(id, &p.action, p.max_pause)?;
                }
                _ => {
                    ensure!(code.is_none(), Error::<T>::WrongPreimage);
                    Self::apply_internal(id, &p.action, p.max_pause)?;
                    T::ActionExecutor::execute(id, p.track, &p.action)?;
                }
            }
            p.status = Status::Executed;
            ActiveByTrack::<T>::try_mutate(p.track, |n| -> DispatchResult {
                *n = n.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Proposals::<T>::insert(id, p);
            ActiveProposals::<T>::try_mutate(|v| -> DispatchResult {
                *v = v.checked_sub(1).ok_or(Error::<T>::Overflow)?;
                Ok(())
            })?;
            Self::deposit_event(Event::Executed { id, executor: who });
            Ok(())
        }
        pub fn governance_authority_active() -> bool {
            match GovernanceAuthorityActive::<T>::try_get() {
                Ok(true) => return true,
                Err(_) if GovernanceAuthorityActive::<T>::exists() => return true,
                _ => {}
            }
            // A partial/corrupt migration must never restore legacy authority.
            for (decoded, exists) in [
                (
                    CouncilMembers::<T>::try_get(),
                    CouncilMembers::<T>::exists(),
                ),
                (SafetyMembers::<T>::try_get(), SafetyMembers::<T>::exists()),
            ] {
                match decoded {
                    Ok(members) if !members.is_empty() => return true,
                    Err(_) if exists => return true,
                    _ => {}
                }
            }
            use frame_support::storage::StoragePrefixedMap;
            let prefix =
                <AdoptedTrackPolicies<T> as StoragePrefixedMap<TrackPolicy>>::final_prefix();
            sp_io::storage::next_key(&prefix).is_some_and(|key| key.starts_with(&prefix))
        }
        pub fn now() -> u64 {
            frame_system::Pallet::<T>::block_number().saturated_into()
        }
        pub fn new_work_paused() -> bool {
            Self::now() < NewWorkPauseUntil::<T>::get()
        }
        fn validate_action(action: &Action<T::AccountId>) -> DispatchResult {
            match action {
                Action::EmergencyPause { incident, duration }
                | Action::ExtendEmergency { incident, duration } => ensure!(
                    *incident != [0; 32] && *duration > 0 && *duration <= T::MaxPauseBlocks::get(),
                    Error::<T>::InvalidPause
                ),
                Action::Resume { incident } | Action::HaltRewards { incident } => {
                    ensure!(*incident != [0; 32], Error::<T>::InvalidEvidence)
                }
                Action::Grant {
                    id,
                    project,
                    milestone,
                    ..
                } => ensure!(
                    *id != [0; 32] && *project != [0; 32] && *milestone != [0; 32],
                    Error::<T>::InvalidEvidence
                ),
                Action::SealDeliveryPeriod {
                    jobs,
                    budget,
                    evidence,
                    ..
                } => {
                    ensure!(
                        !jobs.is_empty() && *budget > 0 && *evidence != [0; 32],
                        Error::<T>::InvalidEvidence
                    );
                    for (i, job) in jobs.iter().enumerate() {
                        ensure!(
                            *job != [0; 32] && !jobs[..i].contains(job),
                            Error::<T>::InvalidEvidence
                        );
                    }
                }
                Action::ReconcileEconomicsCommitments { evidence }
                | Action::ResumeRewards { evidence } => {
                    ensure!(*evidence != [0; 32], Error::<T>::InvalidEvidence)
                }
                Action::AttestCommercial {
                    job,
                    spec_hash,
                    net_fee,
                    evidence,
                } => ensure!(
                    *job != [0; 32]
                        && *spec_hash != [0; 32]
                        && *net_fee > 0
                        && *evidence != [0; 32],
                    Error::<T>::InvalidEvidence
                ),
                Action::AllocateTeam {
                    beneficiary,
                    amount,
                    evidence,
                } => {
                    ensure!(
                        *amount > 0 && *evidence != [0; 32],
                        Error::<T>::InvalidEvidence
                    );
                    ensure!(
                        !T::ProtectedAccounts::contains(beneficiary),
                        Error::<T>::ConflictOfInterest
                    );
                }
                Action::AttestSession {
                    pool,
                    recipients,
                    evidence,
                    ..
                } => {
                    ensure!(
                        (*pool == 3 || *pool == 6)
                            && !recipients.is_empty()
                            && *evidence != [0; 32],
                        Error::<T>::InvalidEvidence
                    );
                    let mut total = 0u128;
                    for (i, (beneficiary, amount)) in recipients.iter().enumerate() {
                        ensure!(
                            *amount > 0
                                && !recipients[..i].iter().any(|(who, _)| who == beneficiary),
                            Error::<T>::InvalidEvidence
                        );
                        ensure!(
                            !T::ProtectedAccounts::contains(beneficiary),
                            Error::<T>::ConflictOfInterest
                        );
                        total = total.checked_add(*amount).ok_or(Error::<T>::Overflow)?;
                    }
                }
                Action::UpgradeReview {
                    code_hash,
                    audit,
                    migration,
                    rollback,
                } => ensure!(
                    *code_hash != [0; 32]
                        && *audit != [0; 32]
                        && *migration != [0; 32]
                        && *rollback != [0; 32],
                    Error::<T>::InvalidEvidence
                ),
                Action::SupplyReview {
                    policy_hash,
                    audit,
                    migration,
                    rollback,
                }
                | Action::AdoptSupplyFreeze {
                    policy_hash,
                    audit,
                    migration,
                    rollback,
                    ..
                } => ensure!(
                    *policy_hash != [0; 32]
                        && *audit != [0; 32]
                        && *migration != [0; 32]
                        && *rollback != [0; 32],
                    Error::<T>::InvalidEvidence
                ),
                _ => {}
            }
            Ok(())
        }
        fn apply_internal(
            id: [u8; 32],
            action: &Action<T::AccountId>,
            max_pause: u64,
        ) -> DispatchResult {
            let now = Self::now();
            match action {
                Action::HaltRewards { incident } => {
                    ensure!(!RewardsHalted::<T>::get(), Error::<T>::InvalidRewardState);
                    RewardsHalted::<T>::put(true);
                    Self::deposit_event(Event::RewardsHalted {
                        incident: *incident,
                    });
                }
                Action::ResumeRewards { evidence } => {
                    ensure!(RewardsHalted::<T>::get(), Error::<T>::InvalidRewardState);
                    RewardsHalted::<T>::put(false);
                    Self::deposit_event(Event::RewardsResumed {
                        evidence: *evidence,
                    });
                }
                Action::EmergencyPause { incident, duration } => {
                    let first = EmergencyWindowStart::<T>::get().unwrap_or(now);
                    let ceiling = match EmergencyWindowCeiling::<T>::get() {
                        Some(value) => value,
                        None => first.checked_add(max_pause).ok_or(Error::<T>::Overflow)?,
                    };
                    let until = now.checked_add(*duration).ok_or(Error::<T>::Overflow)?;
                    ensure!(until <= ceiling, Error::<T>::InvalidPause);
                    if Self::new_work_paused() {
                        ensure!(
                            ActiveIncident::<T>::get() == Some(*incident),
                            Error::<T>::WrongIncident
                        );
                    }
                    EmergencyWindowStart::<T>::put(first);
                    EmergencyWindowCeiling::<T>::put(ceiling);
                    ActiveIncident::<T>::put(incident);
                    NewWorkPauseUntil::<T>::put(NewWorkPauseUntil::<T>::get().max(until));
                    Self::deposit_event(Event::EmergencyOverlay {
                        incident: *incident,
                        until: NewWorkPauseUntil::<T>::get(),
                        extended: false,
                    });
                }
                Action::ExtendEmergency { incident, duration } => {
                    ensure!(
                        ActiveIncident::<T>::get() == Some(*incident),
                        Error::<T>::WrongIncident
                    );
                    let pause_until = NewWorkPauseUntil::<T>::get();
                    ensure!(
                        pause_until > 0 && now <= pause_until,
                        Error::<T>::InvalidPause
                    );
                    ensure!(
                        *duration > 0 && *duration <= max_pause,
                        Error::<T>::InvalidPause
                    );
                    let until = now.checked_add(*duration).ok_or(Error::<T>::Overflow)?;
                    EmergencyWindowStart::<T>::put(now);
                    EmergencyWindowCeiling::<T>::put(until);
                    NewWorkPauseUntil::<T>::put(until);
                    Self::deposit_event(Event::EmergencyOverlay {
                        incident: *incident,
                        until,
                        extended: true,
                    });
                }
                Action::Resume { incident } => {
                    ensure!(
                        ActiveIncident::<T>::get() == Some(*incident),
                        Error::<T>::WrongIncident
                    );
                    NewWorkPauseUntil::<T>::kill();
                    Self::deposit_event(Event::EmergencyResumed {
                        incident: *incident,
                    });
                }
                Action::UpgradeReview { code_hash, .. } => {
                    ensure!(
                        !UpgradeReviews::<T>::contains_key(code_hash),
                        Error::<T>::Duplicate
                    );
                    UpgradeReviews::<T>::insert(code_hash, id);
                    Self::deposit_event(Event::UpgradeReviewApproved {
                        code_hash: *code_hash,
                        proposal: id,
                    });
                }
                Action::SupplyReview { policy_hash, .. } => {
                    ensure!(
                        !SupplyReviews::<T>::contains_key(policy_hash),
                        Error::<T>::Duplicate
                    );
                    SupplyReviews::<T>::insert(policy_hash, id);
                    Self::deposit_event(Event::SupplyReviewApproved {
                        policy_hash: *policy_hash,
                        proposal: id,
                    });
                }
                Action::AdoptSupplyFreeze { policy_hash, .. } => {
                    ensure!(
                        !SupplyFreezeApprovals::<T>::contains_key(policy_hash),
                        Error::<T>::Duplicate
                    );
                    SupplyFreezeApprovals::<T>::insert(policy_hash, id);
                    Self::deposit_event(Event::SupplyFreezeApproved {
                        policy_hash: *policy_hash,
                        proposal: id,
                    });
                }
                _ => {}
            }
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests;
