#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod compute_governance;
pub mod compute_supply;

use alloc::string::String;
use codec::Encode;
use flchain_aggregation as pallet_aggregation;
use flchain_compute_economics as pallet_compute_economics;
use flchain_compute_governance as pallet_compute_governance;
use flchain_compute_settlement as pallet_compute_settlement;
use flchain_dpos as pallet_dpos;
use flchain_fl_pow as pallet_fl_pow;
use flchain_rewards as pallet_rewards;
use flchain_task_registry as pallet_task_registry;
use frame_support::genesis_builder_helper;
use frame_support::{
    PalletId, construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU8, ConstU16, ConstU32, ConstU64, ConstU128, KeyOwnerProofSystem},
    weights::{ConstantMultiplier, IdentityFee},
};
use pallet_transaction_payment::{self, FungibleAdapter};
use sp_api::impl_runtime_apis;
use sp_consensus_aura::sr25519::AuthorityId as AuraId;
use sp_core::OpaqueMetadata;
use sp_runtime::{
    ApplyExtrinsicResult, MultiSignature, Perbill, generic, impl_opaque_keys,
    traits::{
        AccountIdConversion, BlakeTwo256, Block as BlockT, ConvertInto, IdentifyAccount,
        OpaqueKeys, Verify,
    },
    transaction_validity::TransactionSource,
};
use sp_std::borrow::Cow;
use sp_std::vec::Vec;
use sp_version::RuntimeVersion;

#[cfg(feature = "std")]
include!(concat!(env!("OUT_DIR"), "/wasm_binary.rs"));

pub type Signature = MultiSignature;
pub type AccountId = <<Signature as Verify>::Signer as IdentifyAccount>::AccountId;
pub type Address = sp_runtime::MultiAddress<AccountId, ()>;
pub type Nonce = u32;
pub type Balance = u128;
pub type SignedExtra = (
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    frame_system::CheckTxVersion<Runtime>,
    frame_system::CheckGenesis<Runtime>,
    frame_system::CheckEra<Runtime>,
    frame_system::CheckNonce<Runtime>,
    frame_system::CheckWeight<Runtime>,
    pallet_transaction_payment::ChargeTransactionPayment<Runtime>,
);
pub type Header = generic::Header<u64, BlakeTwo256>;
pub type UncheckedExtrinsic =
    generic::UncheckedExtrinsic<Address, RuntimeCall, Signature, SignedExtra>;
pub type Block = generic::Block<Header, UncheckedExtrinsic>;

#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: Cow::Borrowed("flchain"),
    impl_name: Cow::Borrowed("flchain-dev"),
    authoring_version: 1,
    // 31: task-scoped sketch/audit-failure keys; task-epoch-driven difficulty
    // and cohort sweeps; finalize-only rewards sketch latch.
    // 32: FL-001 protocol manifest + FL-002 tri-state audit policy surface +
    // FL-007 dataset-backed num_samples gate; FL protocol version bumped to 2.
    // 33: authenticated reveal-envelope v2; permissionless settled-vote
    // pruning; enumerable challenge work, challenge-key commit/reveal and
    // missing-committee recovery (FlPow call indices 15..=18).
    // 34: creator reserves fund a sovereign reward pot; audit-final rewards
    // mature into permissionlessly claimable free balances (Rewards calls
    // 10/11). Task completion became a two-phase, permissionlessly finalized
    // drain that refunds only undrawn escrow (TaskRegistry call 18 + call 4).
    // 35: production commitments must bind the exact ordered masked-payload
    // chunk set through a non-zero V2.1 payload Merkle root. The stored
    // optional metadata layout is unchanged; the new genesis policy rejects
    // legacy absence on newly submitted production commitments.
    // 36: FL protocol V5 pins each signed remote audit-reveal envelope by an
    // immutable SHA-256 digest (FlPow storage + call 19). The additive map is
    // retained through fraud challenges and pruned only at terminal audit
    // resolution; no historical stored SCALE value changes layout.
    // 37: FL protocol V6 replaces coordinator-trusted value reveals with the
    // dual-secret threshold-unmask transport. No SCALE storage layout or call
    // index changes; live protocol-v5 rounds must be drained/reset at rollout.
    // 38: task assignment now forms three distinct workers per shard so a
    // legal on-chain schedule can reach the protocol-v6 threshold-unmask
    // path. TaskAssignments keeps its SCALE layout; legacy singleton-assigned
    // tasks must be drained/reset rather than rewritten in flight.
    // 39: the worker-selected public gradient norm is compatibility telemetry
    // only. Its existing proof still establishes range/commitment consistency,
    // but the scalar no longer drives rejection, cohort audit selection,
    // rewards, or slashing because no proof binds it to the training run.
    // 40: `submit_commitment` no longer verifies the VSS range/mod NIZKs on
    // chain (ADR 0047). They cost ~1.25 s of wasm32 execution at 2048 bits,
    // more than the normal-class block budget, and bound only the spec-39
    // telemetry scalar. Proof bytes keep their SCALE layout and are still
    // decoded and claim-checked; the submission weight drops accordingly.
    // 41: FL_PROTOCOL_VERSION 7 (PoTT v3 audit reveals, ADR 0049). Storage,
    // SCALE layouts and extrinsics are unchanged; the bump makes v6 and v7
    // peers refuse each other instead of mis-auditing v3 transcripts.
    // 42: hardware-class-scoped tasks (ADR 0050). New task-registry calls
    // `set_worker_runtime_fingerprints` (19) and
    // `set_verifier_runtime_fingerprints` (20), two new storage maps, two
    // events and two errors (appended). Assignment only schedules workers
    // that declared the task policy's runtime fingerprint, and pins the
    // resolved policy id to the task; audit and challenge committees only
    // draw verifiers that declared the snapshotted policy's fingerprint.
    // Existing storage layouts are unchanged (no migration); undeclared
    // workers and verifiers are ineligible until their daemons declare.
    // 43: FL_PROTOCOL_VERSION 8 (PoTT v4 audit reveals, ADR 0052). Storage,
    // SCALE layouts and extrinsics are unchanged; the chain stores transcript
    // roots only, so the v4 state definition needs no on-chain twin.
    // 44: FL_PROTOCOL_VERSION 9 (ADR 0055). VSS removed from the production
    // profile: `GradientCommitmentData` loses the integer commitment, range
    // proof, both mod proofs and `gradient_norm_quantized`; FlPow call 0
    // (`set_public_params`), `TaskPublicParams`, `AllowDemoParams`, the
    // `allow_insecure_demo_params` genesis field and the `PublicParamsStored`
    // event are gone. Error indices are unchanged. `VerifiedCommitments`
    // changes SCALE layout with no migration: drain and reset (docs/COMPAT.md).
    // The call change bumps `transaction_version` to 2.
    // 45: FL_PROTOCOL_VERSION 10 (ADR 0056). `ConflictingProposal` challenge
    // evidence now binds the leader's signature to a domain-separated digest
    // of (round context ‖ alternative hash) instead of the raw hash, so a
    // receipt signature can no longer be replayed as equivocation evidence.
    // Attestation committees are snapshotted at round open; committee loss
    // reports keep a fixed post-finalization window that `settle_round`
    // cannot close early; `open_round` requires a verified-commitment shard;
    // `create_task` rejects epoch 0; audit verdicts require the worker's
    // committed reveal digest to be determinate; `UnbondingDelayBlocks`
    // covers the full equivocation-provable window. Call indices unchanged.
    // 46: FL_PROTOCOL_VERSION 10 (unchanged). Closes the RequireTranscript
    // first-epoch deadlock: `commit_task_dataset` coverage starts at
    // `task.epoch + 1`, so a fresh task's first epoch could never admit a
    // commitment and `task.epoch` could never advance. Task-registry gains
    // `TaskEpochStartedAt` (stamped at assignment and each epoch advance;
    // additive storage, no migration — pre-spec-46 tasks get the stamp on
    // their next advance). FlPow gains call 20 `skip_empty_task_epoch`, a
    // permissionless crank that advances an epoch carrying ZERO verified
    // commitments once `EmptyEpochGraceBlocks` has elapsed, and the
    // `EmptyTaskEpochSkipped` event plus the `EpochNotEmpty`,
    // `EpochGraceNotElapsed` and `EpochStartUnknown` errors.
    // 47: FL_PROTOCOL_VERSION 10 (unchanged). A PoTT audit that closes
    // INCONCLUSIVE because the audited worker never committed its
    // `AuditRevealDigests` entry (call 19) is now attributable worker
    // silence rather than free abstention (ADR 0058): `close_audit_vote`
    // counts it in the new per-worker `MissedAuditReveals` map, feeds the
    // chain-maintained reliability score a failed-audit observation, and
    // slashes `MissedAuditRevealSlashBps` (500 bps) of the worker's
    // `WORKER_RESERVE_ID` bond via task-registry's new `slash_worker_bond`.
    // The "digest committed but unreachable/undecodable" inconclusive
    // subpath stays penalty-free — off-chain fetch is infrastructure,
    // never worker fault. New additive storage prefix `MissedAuditReveals`
    // (zero-filled for pre-spec-47 workers), appended events
    // `FlPow.AuditRevealMissed` and `TaskRegistry.WorkerBondSlashed`, one
    // new Config constant. Call indices and `transaction_version` (2) are
    // unchanged.
    // 48: FL_PROTOCOL_VERSION 10 (unchanged). Closes the `num_samples`
    // reward-inflation channel (ADR 0059): admission capped the
    // self-reported count only by `MaxSamplesPerRound` and the dataset
    // commitment's `n_records`, so a worker could claim `n_records`
    // samples while training tiny batches — the audit re-executes
    // selected steps, it does not recount samples. When the commitment
    // carries the PoTT binding, `verify_commitment` now also requires
    // `num_samples <= transcript_meta.num_leaves * MaxBatchSizePerStep`
    // (runtime: 256, the audit reveal budget; a round whose per-step
    // batch exceeds it can never be revealed). No meta, no new check.
    // New appended error `NumSamplesExceedsStepBudget` and one new
    // `#[pallet::constant]`; no storage, SCALE, call or wire change.
    // 49: ADR 0060 permits cohort-qualified V2 bootstrap, freezes assigned
    // shard expectations, and atomically closes empty rounds on epoch rescue.
    // No storage/SCALE/call or receipt domain change; FL protocol stays 10.
    // 50: DA admission, reserve/reliability gates and verifier liabilities (ADR 0061).
    // 51: isolated native compute settlement and funded economic budgets.
    // 52: shared audit-miss sanctions, economic/quality/alignment corrections (ADR 0084).
    // 53: hard training/funding bounds, collateral retries, clipped alignment and reliability (ADR 0087).
    // 54: FL_PROTOCOL_VERSION 13 (unchanged). On-chain reward kill switch (ADR 0088):
    // ComputeGovernance.RewardsHalted, HaltRewards/ResumeRewards actions;
    // upgrading from <54 halts rewards until governance explicitly resumes them.
    // 57: FL_PROTOCOL_VERSION 14. FlPow.submit_commitment_batch
    // (call 21, ADR 0094): worker-signed commitments submitted in batches.
    // 58: FL 14 unchanged. Five-worker shards, bounded assignment pages,
    // and epoch-paged verified commitments (ADR 0095).
    // 59: retain per-account shard occupancy across tasks and epochs
    // (ADR 0096). No wire, signature, proof, or receipt changes. FL stays 14.
    spec_version: 59,
    impl_version: 1,
    apis: RUNTIME_API_VERSIONS,
    transaction_version: 2,
    system_version: 1,
};

/// FL application-protocol version, independent of the Substrate
/// `spec_version`. Carried in protobuf envelopes and (from M2 on) in every
/// new signature / proof domain separator. Bump on any wire- or
/// domain-incompatible FL-layer change; receivers must reject versions they
/// do not support instead of guessing semantics from field shapes.
///
/// v2 (FL-001/FL-002/FL-007): tri-state audit verdict semantics and the
/// chain-side audit-policy read path. Older v1 nodes must not interpret a
/// v2 sidecar's INCONCLUSIVE abstention as a FAIL vote.
///
/// v3: the selected-reveal mailbox carries the PoTT transcript using the v2
/// finite tagged codec and authenticates its canonical envelope with the
/// worker's sr25519 account. Mixed v2/v3 sidecars must not roll through a live
/// audit window: unsigned or legacy envelopes cause v3 verifiers to abstain.
///
/// v4: V2.1 commitments, chunk transport, and receipts bind the exact ordered
/// masked-payload chunk set through a domain-separated Merkle root. Production
/// genesis rejects commitments that omit that root.
///
/// v5: remote audit reveals use a genesis- and audit-context-bound signed
/// envelope whose exact bytes are SHA-256 anchored on chain before publication.
/// Base and challenge committees must fetch and re-execute that same digest.
///
/// v6: secure aggregation uses an encrypted, acknowledged threshold-share
/// relay plus an immutable unmask plan. Pairwise DH keys are recoverable only
/// for excluded dealers; included workers release only their independent
/// self-mask seed, preventing the coordinator from opening an individual
/// submitted update by falsely labelling it dropped.
///
/// v7: PoTT v3 audit reveals open the successor optimizer state of every
/// audited step, and workers clear optimizer state at round start (ADR 0049).
/// A v6 auditor would reject such a reveal as malformed and FAIL an honest
/// worker, so mixed v6/v7 peers must refuse each other. Aggregation evidence
/// keeps its protocol-6 meaning.
///
/// v8: PoTT v4 audit reveals hold trainable parameters only, bind frozen
/// parameters through `frozen_root`, and carry the optimizer state in a typed
/// lossless layout (ADR 0052). A v7 auditor would hash such a reveal under
/// the v3 rules and FAIL an honest worker, so v7 and v8 peers must refuse
/// each other. Aggregation evidence keeps its protocol-6 meaning.
///
/// v9: commitments no longer carry the VSS integer commitment, range proof,
/// mod proofs or norm scalar, and tasks no longer have RSA public parameters
/// (ADR 0055). The `submit_commitment` SCALE layout and the protobuf
/// `GradientCommitment` change, so v8 and v9 peers must refuse each other.
///
/// v10: aggregation challenge evidence for a conflicting proposal signs the
/// domain-separated `conflict_evidence_digest` (round context ‖ alternative
/// hash) rather than the bare hash, and the legacy secure-agg round id binds
/// the shard (ADR 0056). A v9 verifier verifying the raw hash would accept
/// replayed receipt signatures as equivocation proof, so v9 and v10 peers
/// must refuse each other on the evidence plane.
/// Protocol 11 adds genesis-bound worker signatures to vector preparation
/// (ADR 0061). Payload, threshold and receipt subprotocols stay at version 8.
/// Protocol 14 introduces a versioned batch-leaf signature domain (ADR 0094).
/// The existing single-submit VRF and receipt subprotocols are unchanged.
pub const FL_PROTOCOL_VERSION: u32 = 14;

/// A one-block post-settlement boundary keeps reward settlement and maturity
/// independently observable. Audit/challenge finality is enforced before
/// settlement; this delay is not a substitute for that security gate.
pub const REWARD_MATURITY_DELAY_BLOCKS: u64 = 1;

/// Hard bound for the permissionless reward-maturity crank.
pub const MAX_MATURE_REWARDS_PER_CALL: u32 = 64;

/// Minimum delay after a creator announces task completion. Actual completion
/// also requires the runtime's aggregation/audit/reward drain guard to pass.
pub const TASK_COMPLETION_COOLDOWN_BLOCKS: u64 = 1_400;

/// Number of PoTT transcript steps sampled and re-executed per audited round.
///
/// Exported so the node's chain-spec parser and generated capability manifest
/// validate an injected policy against the exact runtime limit instead of a
/// duplicated literal.
pub const AUDITED_STEPS_PER_ROUND: u32 = 5;

#[cfg(feature = "std")]
pub fn native_version() -> sp_version::NativeVersion {
    sp_version::NativeVersion {
        runtime_version: VERSION,
        can_author_with: Default::default(),
    }
}

parameter_types! {
    pub Version: RuntimeVersion = VERSION;
    // S8 (docs/FLPOW_SECURITY.md): raised 5% -> 25% because P2b made an
    // audit cost ~0.6% of the round it audits instead of 100%. Cheap
    // verification is what lets the audit rate rise, and a 5x rate cuts the
    // bond the safety condition demands by 5x for the same deterrence.
    pub const AuditProbability: Perbill = Perbill::from_percent(25);
    /// Spec 55: per-block hook budget for the audit-selection queue
    /// (250 ms of the 1 s block; proof size is unmetered on this solochain).
    pub const AuditResolutionBudget: frame_support::weights::Weight =
        frame_support::weights::Weight::from_parts(250_000_000_000, u64::MAX / 4);
    // Legacy compatibility metadata; norm deviation is inert since spec 39.
    pub const MaxNormDeviationMultiplier: u128 = 3;
    pub const MinCandidateStake: u128 = 1_000;
    /// One session (= one chain epoch) is 200 blocks: ~10 min at 3 s blocks.
    /// pallet-session drives the DPoS election at every boundary.
    pub const SessionPeriod: u64 = 200;
    pub const SessionOffset: u64 = 0;
    /// Mempool TTL for GRANDPA equivocation-report extrinsics — how long a
    /// submitted report stays valid in the transaction pool, NOT how long an
    /// equivocation remains provable. The provable window is
    /// `MaxSetIdSessionEntries` sessions (168 × 200 = 33_600 blocks) and the
    /// DPoS unbonding delay must be >= THAT so an equivocator cannot
    /// withdraw stake before late-surfacing evidence can still be proven.
    pub const ReportLongevity: u64 = 1400;
}

// Session keys: one sr25519 Aura authoring key and one ed25519 GRANDPA
// voter key per validator, rotated atomically at session boundaries.
impl_opaque_keys! {
    pub struct SessionKeys {
        pub aura: Aura,
        pub grandpa: Grandpa,
    }
}

construct_runtime!(
    pub enum Runtime {
        System: frame_system,
        Balances: pallet_balances,
        TransactionPayment: pallet_transaction_payment,
        Sudo: pallet_sudo,
        Dpos: pallet_dpos,
        TaskRegistry: pallet_task_registry,
        FlPow: pallet_fl_pow,
        Rewards: pallet_rewards,
        // Consensus stack (M1). NOTE: Session genesis must build after
        // Balances (candidate bonds) and Dpos (candidate set) — appending
        // the consensus pallets here also keeps the existing call indices.
        Timestamp: pallet_timestamp,
        Authorship: pallet_authorship,
        Session: pallet_session,
        Historical: pallet_session::historical,
        Aura: pallet_aura,
        Grandpa: pallet_grandpa,
        Offences: pallet_offences,
        // M2: on-chain aggregation-round state machine (appended to keep
        // existing pallet/call indices stable).
        Aggregation: pallet_aggregation,
        ComputeSettlement: pallet_compute_settlement,
        ComputeEconomics: pallet_compute_economics,
        ComputeGovernance: pallet_compute_governance,
    }
);

#[derive_impl(frame_system::config_preludes::SolochainDefaultConfig)]
impl frame_system::Config for Runtime {
    type BaseCallFilter = compute_supply::FixedSupplyFilter;
    type Block = Block;
    type Version = Version;
    type AccountData = pallet_balances::AccountData<Balance>;
    // Spec 55 (ADR 0092): price storage access. The solochain default `()`
    // charged every read and write as free, so declared weights covered
    // compute only. Substrate's RocksDB reference costs: 25 us per read,
    // 100 us per write.
    type DbWeight = frame_support::weights::constants::RocksDbWeight;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Runtime {
    type Balance = Balance;
    type AccountStore = System;
    type ExistentialDeposit = ConstU128<1>;
    type WeightInfo = ();
    // Named reserves are used for the worker registration bond
    // (task-registry WORKER_RESERVE_ID = *b"flworker"), slashed by the rewards
    // pallet. The default prelude uses () for these, which does not support
    // named reserves.
    type ReserveIdentifier = [u8; 8];
    type MaxReserves = ConstU32<8>;
    // pallet-session 45 places a (zero) hold when session keys are set, so
    // the runtime-level composite hold/freeze reasons must be wired up.
    type RuntimeHoldReason = RuntimeHoldReason;
    type RuntimeFreezeReason = RuntimeFreezeReason;
}

parameter_types! {
    pub const TransactionByteFee: Balance = 1;
}

impl pallet_transaction_payment::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type OnChargeTransaction = FungibleAdapter<Balances, ()>;
    type OperationalFeeMultiplier = ConstU8<5>;
    type WeightToFee = IdentityFee<Balance>;
    type LengthToFee = ConstantMultiplier<Balance, TransactionByteFee>;
    type FeeMultiplierUpdate = ();
    type WeightInfo = ();
}

impl pallet_sudo::Config for Runtime {
    type RuntimeCall = RuntimeCall;
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
}

// ---------------------------------------------------------------------------
// Consensus pallets (Timestamp / Authorship / Session / Aura / GRANDPA /
// Offences). Aura + GRANDPA authorities rotate atomically with the DPoS
// election through pallet-session; flchain-dpos is the SessionManager.
// ---------------------------------------------------------------------------

impl pallet_timestamp::Config for Runtime {
    type Moment = u64;
    type OnTimestampSet = Aura;
    // Aura slot duration = 2 x MinimumPeriod = 3 000 ms (3 s blocks).
    type MinimumPeriod = ConstU64<1_500>;
    type WeightInfo = ();
}

impl pallet_aura::Config for Runtime {
    type AuthorityId = AuraId;
    type DisabledValidators = Session;
    type MaxAuthorities = ConstU32<32>;
    type AllowMultipleBlocksPerSlot = ConstBool<false>;
    type SlotDuration = pallet_aura::MinimumPeriodTimesTwo<Runtime>;
}

impl pallet_authorship::Config for Runtime {
    type FindAuthor = pallet_session::FindAccountFromAuthorIndex<Self, Aura>;
    type EventHandler = ();
}

impl pallet_session::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type ValidatorId = AccountId;
    type ValidatorIdOf = ConvertInto;
    type ShouldEndSession = pallet_session::PeriodicSessions<SessionPeriod, SessionOffset>;
    type NextSessionRotation = pallet_session::PeriodicSessions<SessionPeriod, SessionOffset>;
    // The DPoS election is the validator-set source; the historical wrapper
    // notes a merkle root of every session's validator set so GRANDPA
    // key-ownership proofs can reach back `ReportLongevity` blocks.
    type SessionManager =
        pallet_session::historical::NoteHistoricalRoot<Runtime, ComputeDposSessionManager>;
    type SessionHandler = <SessionKeys as OpaqueKeys>::KeyTypeIdProviders;
    type Keys = SessionKeys;
    type DisablingStrategy = ();
    type WeightInfo = ();
    // No deposit is charged for registering session keys: candidates already
    // bond MinCandidateStake through the DPoS pallet.
    type Currency = Balances;
    type KeyDeposit = ConstU128<0>;
}

/// Unit full-identification: key-ownership proofs only need set membership;
/// the slashable amount is looked up from the DPoS candidate bond at offence
/// time (see `flchain_dpos::slash_offender`).
pub struct UnitIdentificationOf;
impl sp_runtime::traits::Convert<AccountId, Option<()>> for UnitIdentificationOf {
    fn convert(_: AccountId) -> Option<()> {
        Some(())
    }
}

impl pallet_session::historical::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type FullIdentification = ();
    type FullIdentificationOf = UnitIdentificationOf;
}

impl pallet_grandpa::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
    type MaxAuthorities = ConstU32<32>;
    type MaxNominators = ConstU32<0>;
    // Set-id -> session mappings kept for equivocation report validation.
    // This bounds the provable window (168 sessions = 33_600 blocks);
    // UnbondingDelayBlocks is sized to it, not to ReportLongevity.
    type MaxSetIdSessionEntries = ConstU64<168>;
    type KeyOwnerProof = sp_session::MembershipProof;
    type EquivocationReportSystem =
        pallet_grandpa::EquivocationReportSystem<Self, Offences, Historical, ReportLongevity>;
}

impl pallet_offences::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type IdentificationTuple = pallet_session::historical::IdentificationTuple<Self>;
    type OnOffenceHandler = Dpos;
}

// GRANDPA equivocation reports are submitted as unsigned (bare) extrinsics
// from the node's offchain context.
impl<LocalCall> frame_system::offchain::CreateTransactionBase<LocalCall> for Runtime
where
    RuntimeCall: From<LocalCall>,
{
    type Extrinsic = UncheckedExtrinsic;
    type RuntimeCall = RuntimeCall;
}

impl<LocalCall> frame_system::offchain::CreateBare<LocalCall> for Runtime
where
    RuntimeCall: From<LocalCall>,
{
    fn create_bare(call: Self::RuntimeCall) -> Self::Extrinsic {
        UncheckedExtrinsic::new_bare(call)
    }
}

/// Candidates qualify for election only once their session keys are on
/// record; otherwise pallet-session would silently drop them from the
/// authority set it hands to Aura/GRANDPA.
pub struct SessionKeyFilter;
impl frame_support::traits::Contains<AccountId> for SessionKeyFilter {
    fn contains(who: &AccountId) -> bool {
        pallet_session::NextKeys::<Runtime>::contains_key(who)
    }
}

#[cfg(feature = "runtime-benchmarks")]
pub struct DposBenchmarkHelper;
#[cfg(feature = "runtime-benchmarks")]
impl pallet_dpos::BenchmarkHelper<AccountId> for DposBenchmarkHelper {
    fn register_session_keys(who: &AccountId) {
        let keys = SessionKeys {
            aura: sp_core::sr25519::Public::from_raw([1u8; 32]).into(),
            grandpa: sp_core::ed25519::Public::from_raw([2u8; 32]).into(),
        };
        pallet_session::NextKeys::<Runtime>::insert(who, keys);
    }
}

impl pallet_dpos::Config for Runtime {
    type MaxCandidates = ConstU32<128>;
    type MaxActiveDelegates = ConstU32<21>;
    type MinCandidateStake = MinCandidateStake;
    type SessionKeyRegistered = SessionKeyFilter;
    // 168 sessions (33_600 blocks) = MaxSetIdSessionEntries × SessionPeriod:
    // released bonds stay reserved (slashable) for the entire window in
    // which a GRANDPA equivocation can still be proven — not merely for the
    // report's mempool TTL (ReportLongevity).
    type UnbondingDelayBlocks = ConstU32<33_600>;
    type MaxUnbondingChunks = ConstU32<8>;
    // Bound per-call delegation cleanup on candidate unregister/slash so a
    // popular candidate cannot blow the fixed extrinsic weight (Codex P1);
    // leftovers are drained by `crank_delegation_cleanup`.
    type MaxDelegationsPerCleanup = ConstU32<64>;
    type MaxPendingCleanupCandidates = ConstU32<16>;
    type EpochObservers = (TaskRegistry, Rewards, FlPow);
    type StakeCurrency = Balances;
    type WeightInfo = pallet_dpos::weights::SubstrateWeight<Runtime>;
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = DposBenchmarkHelper;
}

/// Reads the live dpos epoch so the task-registry storage migration can seed
/// its `CurrentEpoch` on a mid-epoch upgrade (Codex P2).
pub struct DposEpochProvider;
impl frame_support::traits::Get<u32> for DposEpochProvider {
    fn get() -> u32 {
        pallet_dpos::Pallet::<Runtime>::current_epoch()
    }
}

/// Cross-pallet task shutdown proof. A completion request may refund its
/// creator only after every commitment admitted before the request has left
/// the aggregation, audit, and reward-settlement state machines.
pub struct RuntimeTaskCompletionGuard;
impl pallet_task_registry::TaskCompletionGuard for RuntimeTaskCompletionGuard {
    fn is_drained(task_id: pallet_task_registry::TaskId, drain_epoch: u32) -> bool {
        !FlPow::has_unresolved_task_work(task_id)
            && !Rewards::has_unsettled_task_rewards(task_id)
            && !Aggregation::has_completion_work(task_id, drain_epoch)
    }
}

/// A worker bond stays reserved while any audit or reward settlement that
/// can still slash it is outstanding, regardless of `UnbondingDelay`.
pub struct RuntimeWorkerUnbondGuard;
impl pallet_task_registry::WorkerUnbondGuard<AccountId> for RuntimeWorkerUnbondGuard {
    fn has_outstanding_liability(worker: &AccountId) -> bool {
        FlPow::has_open_audit_work(worker) || Rewards::has_unsettled_contributions(worker)
    }
}

pub struct RuntimeVerifierUnbondGuard;
impl pallet_task_registry::VerifierUnbondGuard<AccountId> for RuntimeVerifierUnbondGuard {
    fn has_outstanding_liability(verifier: &AccountId) -> bool {
        FlPow::has_open_verifier_liability(verifier)
    }
}

/// Transactional lifecycle bridge for the bounded aggregation drain. The
/// request hook freezes all pre-request shard work before the completion
/// request becomes externally visible; the completion hook reclaims the
/// ephemeral drain/barrier state after the task escrow is safely refunded.
pub struct RuntimeTaskCompletionObserver;
impl pallet_task_registry::TaskCompletionObserver for RuntimeTaskCompletionObserver {
    fn on_requested(
        task_id: pallet_task_registry::TaskId,
        drain_epoch: u32,
    ) -> frame_support::dispatch::DispatchResult {
        Aggregation::begin_completion_drain(task_id, drain_epoch)
    }

    fn on_completed(task_id: pallet_task_registry::TaskId, drain_epoch: u32) {
        Aggregation::finish_completion_drain(task_id, drain_epoch);
    }
}

impl pallet_task_registry::Config for Runtime {
    type MaxTrainSteps = <Runtime as pallet_fl_pow::Config>::MaxTrainSteps;
    type RewardsActive = compute_governance::RewardsActiveGate;
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    // The population, a single task, and each scheduler dispatch have
    // independent ceilings. 64 groups × 5 accounts, 16 shards × 5 slots.
    type MaxActiveWorkers = ConstU32<320>;
    type MaxPendingTasksPerEpoch = ConstU32<64>;
    type MaxTasksPerAssignmentCall = ConstU32<8>;
    type MaxAssignmentsPerTask = ConstU32<80>;
    type MinWorkersPerShard = ConstU32<5>;
    // Hard cap on concurrently active tasks; bounds per-task index storage.
    type MaxActiveTasks = ConstU32<10_000>;
    // Seeds task-registry CurrentEpoch from dpos on storage migration.
    type EpochProvider = DposEpochProvider;
    type TaskEpochObserver = FlPow;
    type TaskCompletionGuard = RuntimeTaskCompletionGuard;
    type WorkerUnbondGuard = RuntimeWorkerUnbondGuard;
    type VerifierUnbondGuard = RuntimeVerifierUnbondGuard;
    type TaskRuntimeFingerprint = FlPow;
    type TaskCompletionObserver = RuntimeTaskCompletionObserver;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<false>;
    type Currency = Balances;
    type WeightInfo = pallet_task_registry::weights::SubstrateWeight<Runtime>;
    // Worker registration bond (reserved under WORKER_RESERVE_ID, slashable).
    // MED-3: raised 1_000 -> 15_000 so the S8 expected penalty
    // P_audit * f_slash * bond = 0.25 * 0.10 * 15_000 = 375 exceeds 3x the
    // BaseRewardPerCommitment (3 * 100 = 300) with margin, and the max
    // admissible expected_round_cost rises 8.33 -> 125 so a task's declared
    // round cost can actually cover its per-commitment reward. Dev/local
    // chain specs and tests fund workers far above this, so the barrier only
    // moves in token terms (~1.5e-8 CMP at 12 decimals).
    type MinWorkerBond = ConstU128<15_000>;
    // S8 economic safety: P_audit * f_slash * bond > lambda * C_round.
    // These MUST track their live counterparts — asserted in
    // `economic_constants_match_the_live_parameters`.
    type EconomicSafetyMarginX100 = ConstU32<300>;
    type AuditProbabilityBps = ConstU16<2_500>;
    type AuditFailureSlashBps = ConstU16<1_000>;
    type MaxRewardPerCommitment = <Runtime as pallet_rewards::Config>::BaseRewardPerCommitment;
    // MED-4: STRICT default. Unpriced tasks (expected_round_cost = 0) are
    // rejected unless genesis explicitly sets `allowUnpricedTasks: true` —
    // dev/local chain specs do that; `scripts/check_prod_spec.py` fails a
    // production spec that leaves it true, because an unpriced task is one
    // the bond cannot be shown to deter.
    type AllowUnpricedTasks = ConstBool<false>;
    // Aggregator bond backing on-chain round records (AGGREGATOR_RESERVE_ID).
    type MinAggregatorBond = ConstU128<5_000>;
    // Production-safe default (matches public_testnet_config /
    // production-genesis-patch.json). Dev/local specs and the test
    // externalities explicitly opt back into instant unbonding.
    type DefaultUnbondingDelayBlocks = ConstU64<201_600>;
    type TaskCompletionCooldownBlocks = ConstU64<TASK_COMPLETION_COOLDOWN_BLOCKS>;
    type MaxCheckpointCidLen = ConstU32<96>;
    // Task creators must escrow at least this reward budget (TASK_RESERVE_ID);
    // worker rewards are drawn from it, so tasks fund the rewards they emit.
    type MinTaskRewardBudget = ConstU128<10_000>;
    type MaxAggregators = ConstU32<16>;
    // P1 (docs/FLPOW_SECURITY.md): the audit-verifier pool. Deliberately
    // independent of the block-producing set — that independence IS the
    // property P1 exists to deliver.
    type MinVerifierBond = ConstU128<1_000>;
    type MaxVerifiers = ConstU32<64>;
    // DEPRECATED (M2): rotation moved to the aggregation pallet's
    // PhaseTimeoutBlocks; kept only for Config source-compatibility.
    type RoundLeaderTimeoutBlocks = ConstU32<40>;
    // The scheduler, global occupancy and completion paths share
    // SubstrateWeight with the mandatory epoch observer (ADR 0096).
}

/// M3 adapter: the aggregation pallet's view of fl-pow's verified V2
/// commitments (worker, shard, committed update root, V2.1 vector length,
/// protocol-v4 masked-payload root, complete masked-payload hash).
/// Keeps the two pallet crates dependency-free of each other.
pub struct FlPowV2Commitments;
impl pallet_aggregation::V2CommitmentProvider<AccountId> for FlPowV2Commitments {
    fn verified_v2_commitments(
        task_id: pallet_task_registry::TaskId,
        epoch: u32,
    ) -> Vec<pallet_aggregation::V2CommitmentInfo<AccountId>> {
        FlPow::v2_commitment_bindings(task_id, epoch)
            .into_iter()
            .map(
                |(
                    worker,
                    shard_index,
                    update_root,
                    vector_len,
                    payload_root,
                    masked_payload_hash,
                )| {
                    pallet_aggregation::V2CommitmentInfo {
                        worker,
                        shard_index,
                        update_root,
                        vector_len,
                        payload_root,
                        masked_payload_hash,
                    }
                },
            )
            .collect()
    }

    fn verified_v2_commitment_shards(
        task_id: pallet_task_registry::TaskId,
        epoch: u32,
    ) -> Vec<u16> {
        FlPow::v2_commitment_shards(task_id, epoch)
    }

    #[cfg(feature = "runtime-benchmarks")]
    fn bench_set_commitments(
        task_id: pallet_task_registry::TaskId,
        epoch: u32,
        infos: Vec<pallet_aggregation::V2CommitmentInfo<AccountId>>,
    ) {
        // Realistic, fully populated records (every optional field Some), so
        // decode/encode cost matches a production commitment.
        let mut shards: Vec<u16> = Vec::new();
        let records: Vec<_> = infos
            .into_iter()
            .map(|info| {
                if !shards.contains(&info.shard_index) {
                    shards.push(info.shard_index);
                }
                pallet_fl_pow::GradientCommitmentData {
                    worker: info.worker,
                    task_id,
                    shard_index: info.shard_index,
                    epoch,
                    num_samples: 65_536,
                    num_steps: 500,
                    dp_sigma_quantized: 1_000_000,
                    dp_noise_commitment: [11u8; 32],
                    vrf_output: pallet_fl_pow::VrfOutputData {
                        pre_output: [12u8; 32],
                        proof: [13u8; 64],
                    },
                    submitted_at: 1,
                    model_hash: [3u8; 32],
                    verification_profile: pallet_task_registry::VerificationProfile::V2Sketch,
                    update_root: info.update_root,
                    masked_payload_hash: info.masked_payload_hash,
                    params_id: [5u8; 32],
                    vector_meta: info.vector_len.map(|vector_len| {
                        pallet_fl_pow::VectorCommitmentMetaData {
                            vector_len,
                            chunk_count: 4096,
                            quantization_version: pallet_fl_pow::V21_QUANTIZATION_VERSION,
                            payload_root: info.payload_root,
                        }
                    }),
                    dp_policy: Some(pallet_fl_pow::DpPolicyData {
                        sample_rate_milli: 10,
                        clip_norm_quantized: 1_000_000,
                        accountant_id: pallet_fl_pow::DP_ACCOUNTANT_ID_RDP,
                    }),
                    transcript_meta: Some(pallet_fl_pow::TrainingTranscriptMetaData {
                        training_commitment: [14u8; 32],
                        transcript_root: [15u8; 32],
                        num_leaves: 500,
                        scale_log2: 16,
                    }),
                }
            })
            .collect();
        let records: frame_support::BoundedVec<_, _> = records
            .try_into()
            .expect("bench commitments fit the per-task bound");
        pallet_fl_pow::VerifiedCommitments::<Runtime>::insert(task_id, records);
        let shards: frame_support::BoundedVec<_, _> = shards
            .try_into()
            .expect("bench shards fit the per-task bound");
        pallet_fl_pow::VerifiedV2CommitmentShards::<Runtime>::insert(task_id, epoch, shards);
    }
}

/// M3 adapter: on-chain-verified V2.1 sketch outcomes feed the rewards
/// pallet keyed by `(task, epoch, worker)`.
pub struct RewardsSketchStatus;
impl pallet_aggregation::SketchStatusNotifier<AccountId> for RewardsSketchStatus {
    fn note_sketch_verified(task_id: pallet_task_registry::TaskId, epoch: u32, worker: &AccountId) {
        Rewards::note_epoch_sketch_verified(task_id, epoch, worker);
    }
}

/// M4 adapter: the round-attestation committee is the active DPoS delegate
/// set (validators double as verifiers, same as the fl-pow audit committee).
pub struct DposAttestationCommittee;
impl pallet_aggregation::AttestationCommitteeProvider<AccountId> for DposAttestationCommittee {
    fn is_member(who: &AccountId) -> bool {
        Dpos::active_delegates().contains(who)
    }
    fn member_count() -> u32 {
        Dpos::active_delegates().len() as u32
    }
    fn members() -> Vec<AccountId> {
        Dpos::active_delegates().into_inner()
    }
}

/// M4 adapter: detached sr25519 verification of leader signatures on
/// challenge evidence (conflicting proposals, submission receipts). The
/// `AccountId32` bytes ARE the sr25519 public key on this chain.
pub struct Sr25519LeaderSignature;
impl pallet_aggregation::LeaderSignatureVerifier<AccountId> for Sr25519LeaderSignature {
    fn verify(signer: &AccountId, message: &[u8; 32], signature: &[u8; 64]) -> bool {
        let public = sp_core::sr25519::Public::from_raw(*AsRef::<[u8; 32]>::as_ref(signer));
        let signature = sp_core::sr25519::Signature::from_raw(*signature);
        sp_io::crypto::sr25519_verify(&signature, &message[..], &public)
    }
}

pub struct EvidenceDrivenAudit;
impl pallet_aggregation::AnomalyAuditProvider<AccountId> for EvidenceDrivenAudit {
    fn request(
        task: pallet_task_registry::TaskId,
        epoch: u32,
        shard: u16,
        worker: &AccountId,
    ) -> bool {
        FlPow::request_anomaly_audit(task, worker, epoch, shard).is_ok()
    }
    fn verdict(
        task: pallet_task_registry::TaskId,
        epoch: u32,
        shard: u16,
        worker: &AccountId,
    ) -> Option<bool> {
        FlPow::final_audit_verdict(task, worker, epoch, shard)
    }
}

pub struct RewardAlignmentRetention;
impl frame_support::traits::Contains<(pallet_task_registry::TaskId, u32)>
    for RewardAlignmentRetention
{
    fn contains((task_id, epoch): &(pallet_task_registry::TaskId, u32)) -> bool {
        pallet_rewards::EpochTouchedTasks::<Runtime>::contains_key(epoch, task_id)
    }
}

impl pallet_aggregation::Config for Runtime {
    type RewardAlignmentRetention = RewardAlignmentRetention;
    type AnomalyAudit = EvidenceDrivenAudit;
    // Includes delayed entropy, base vote, challenge window and second vote.
    type AnomalyAuditTimeoutBlocks = ConstU32<1600>;
    // The FL application-protocol version is part of every RoundContext
    // domain separator.
    type FlProtocolVersion = ConstU32<FL_PROTOCOL_VERSION>;
    // A round is retried at most 4 times (4 leader rotations) before it
    // closes and the cadence opens the next round.
    type MaxAttemptsPerRound = ConstU32<4>;
    // ~2 minutes at 3 s blocks per live phase before the permissionless
    // crank may time an attempt out (matches the old rotation timeout).
    type PhaseTimeoutBlocks = ConstU32<40>;
    // Committee loss reports stay accepted for 100 blocks (~5 min) after
    // finalization regardless of when the permissionless settle runs.
    type LossReportWindowBlocks = ConstU32<100>;
    // Roster snapshots are pinned at round open; bound above
    // MaxActiveDelegates (21) so a snapshot can never truncate.
    type MaxAttestationCommitteeSize = ConstU32<64>;
    // Default target_round_interval_blocks between rounds (~30 s at 3 s
    // blocks, the FL-PoW target round time); per-task override via
    // `set_round_interval`.
    type DefaultRoundIntervalBlocks = ConstU32<10>;
    // Keep 2 rounds of history before permissionless pruning may reclaim
    // outcomes/attempt history (aligned with fl-pow PruneRetentionEpochs).
    type RetentionRounds = ConstU32<2>;
    // M7: round-seed entropy comes from the block hash 5 blocks below the
    // head — deep enough to be GRANDPA-final in normal 3 s-block operation
    // (finality typically lags 2-3 blocks). Heuristic depth, not a finality
    // proof: see the pallet docs for the residual-trust note.
    type SeedFinalityLagBlocks = ConstU32<5>;
    // MED-4: STRICT default. The Phase-2 unattested-finalize bridge is OFF
    // unless genesis explicitly sets `aggregation.allowUnattestedFinalize:
    // true` — dev/local chain specs do that. Production specs get the strict
    // value for free (check_prod_spec.py still requires it present + false).
    type AllowUnattestedFinalize = ConstBool<false>;
    // === M3: V2.1 vector-commitment binding ===
    // Covers task-registry's MAX_V2_SKETCH_DIM (256) opened coordinates.
    type MaxOpenedCoords = ConstU32<256>;
    // Merkle depth 40 supports committed vectors of up to 2^40 coordinates.
    type MaxOpeningProofDepth = ConstU32<40>;
    type MaxOpeningSaltBytes = ConstU32<64>;
    // Per-shard participant cap; the commitment cap also covers other shards.
    type MaxRoundParticipants = ConstU32<64>;
    // crank_round clears RoundOpenings up to this many entries; keep it
    // >= max(MaxRoundParticipants, MaxVerifiedCommitmentsPerTask).
    type MaxOpeningsClear = ConstU32<80>;
    // One alignment entry per (shard, worker) across up to 16 shards per task
    // (task-registry MaxCrtPrimes) — the per-epoch ledger must not fill up
    // after the first shard's participants (Codex P2).
    type MaxAlignmentEntriesPerEpoch = ConstU32<1024>;
    // S6 statistical flags request evidence for the whole cohort. They never
    // authorize individual dropout recovery or establish malicious behavior.
    // 3.5 MAD is the conventional robust-z cutoff; a worker must exceed it on
    // more than 20% of the opened coordinates, because a couple of genuinely
    // large coordinates is normal and only a broad pattern is Byzantine.
    type OutlierTauX100 = ConstU32<350>;
    type OutlierCoordBudgetBps = ConstU16<2_000>;
    type OutlierMadFloorBps = ConstU16<100>;
    // Smaller cohorts remain unscored; this does not establish honest ownership.
    type MinRobustCohort = ConstU32<5>;
    // S5: clamp one coordinate at 4x the cohort's median magnitude, so a
    // single spike cannot buy an alignment score.
    type AlignmentCapX100 = ConstU32<400>;
    type CommitmentSource = FlPowV2Commitments;
    type SketchStatus = RewardsSketchStatus;
    // === M4: attestation quorum, challenges & slashing ===
    type AttestationCommittee = DposAttestationCommittee;
    // Covers the 21-delegate committee with headroom.
    type MaxAttestationVotes = ConstU32<32>;
    type LeaderSignature = Sr25519LeaderSignature;
    // Slash table per docs/AGGREGATOR_DECENTRALIZATION.md §3.3 (basis
    // points of the remaining AGGREGATOR_RESERVE_ID bond): 30% wrong
    // aggregate / 30% conflicting proposal (both evict), 20% proven
    // omission, 2% per withheld (timed-out) attempt.
    type WrongAggregateSlashBps = ConstU32<3_000>;
    type ConflictingProposalSlashBps = ConstU32<3_000>;
    type SelectiveOmissionSlashBps = ConstU32<2_000>;
    type WithholdingSlashBps = ConstU32<200>;
    // === Per-shard rounds (spec 21) ===
    // Covers the 70B/8-shard pipeline target with ample headroom; bounds
    // the epoch-barrier shard vectors.
    type MaxTaskShards = ConstU32<64>;
    type WeightInfo = pallet_aggregation::weights::SubstrateWeight<Runtime>;
}

/// The audit committee is the active DPoS delegate set: validators double as
/// the verification committee during early testnets (M4/M5 of the plan).
pub struct DposAuditCommittee;
impl pallet_fl_pow::AuditCommitteeProvider<AccountId> for DposAuditCommittee {
    fn is_member(who: &AccountId) -> bool {
        Dpos::active_delegates().contains(who)
    }
    fn member_count() -> u32 {
        Dpos::active_delegates().len() as u32
    }
    fn members() -> Vec<AccountId> {
        Dpos::active_delegates().into_inner()
    }
}

pub struct AggregationEmptyEpochCleanup;
impl pallet_fl_pow::EmptyEpochCleanup for AggregationEmptyEpochCleanup {
    fn cleanup(task_id: u64, epoch: u32) -> frame_support::dispatch::DispatchResult {
        Aggregation::close_empty_epoch(task_id, epoch)
    }

    fn weight() -> frame_support::weights::Weight {
        Aggregation::close_empty_epoch_weight()
    }
}

/// Only the signature scheme measured by the batch benchmark is admitted.
pub struct BatchSignatureFilter;
impl frame_support::traits::Contains<MultiSignature> for BatchSignatureFilter {
    fn contains(signature: &MultiSignature) -> bool {
        matches!(signature, MultiSignature::Sr25519(_))
    }
}

impl pallet_fl_pow::Config for Runtime {
    type BatchProtocolVersion = ConstU32<FL_PROTOCOL_VERSION>;
    type LeafSignatureFilter = BatchSignatureFilter;
    type EmptyEpochCleanup = AggregationEmptyEpochCleanup;
    type MaxArchivedCommitmentEpochs = ConstU32<3>;
    type MaxTaskAuditEntries = ConstU32<320>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<80>;
    type MinTrainSteps = ConstU32<50>;
    type MaxTrainSteps = ConstU32<500>;
    type BlockTimeMs = ConstU64<3_000>;
    type TargetRoundTimeMs = ConstU64<30_000>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
    // Minimum DP sigma floor: sigma >= 0.1 at the worker's 1e6 fixed-point
    // quantization scale (see fl/flchain_fl/dp.py::DP_SIGMA_QUANT_SCALE).
    type MinDpSigmaQuantized = ConstU64<100_000>;
    // Maximum DP sigma cap (sigma 5.0): closes the HIGH-3 billing loophole
    // where a self-reported absurd sigma (e.g. 80.0) makes the on-chain
    // per-round epsilon estimate collapse to ~0 while the worker actually
    // trains at a low sigma. 5.0 is far above any realistic production noise
    // multiplier while still letting the on-chain DP budget bite.
    type MaxDpSigmaQuantized = ConstU64<5_000_000>;
    // Self-reported per-round sample count upper bound (MED-6): num_samples is
    // the reward-side contribution weight, so it must be positive and bounded.
    type MaxSamplesPerRound = ConstU32<1_000_000>;
    // spec 48 (ADR 0059): when the commitment carries the PoTT binding,
    // num_samples may not exceed num_leaves * MaxBatchSizePerStep. 256 is the
    // audit reveal budget (MAX_AUDIT_RECORDS_PER_ROUND records per audited
    // round): a round whose per-step batch exceeds it could never build a
    // reveal, so no defensible commitment can claim more samples per step.
    // The bound intentionally covers the whole budget, not budget /
    // AuditedStepsPerRound, because the audit re-executes only m of k steps
    // and unaudited steps may legitimately train on the whole budget.
    type MaxBatchSizePerStep = ConstU32<256>;
    // Sanity ceiling for the committed vector length (vector_meta.vector_len),
    // well above the largest representable model-shard update vector this
    // chain targets (7B model / 4 shards ~ 1.75B coordinates).
    type MaxVectorLen = ConstU32<2_000_000_000>;
    // The canonical runtime rejects the hardcoded small RSA demo group.
    // Tests and pallet mocks opt into demo params explicitly.
    type WeightInfo = pallet_fl_pow::weights::SubstrateWeight<Runtime>;
    // Resolve audits 5 blocks after submission, folding several block hashes.
    type AuditEntropyDelayBlocks = ConstU32<5>;
    // Spec 55 (ADR 0092): the hook may spend up to a quarter of the 1 s block
    // on queued audit selections; `on_idle` drains more with unused weight.
    // Normal-class extrinsics keep their full 750 ms.
    type AuditResolutionBudget = AuditResolutionBudget;
    // Refuse new selections while the oldest queued one is > 50 blocks
    // (2.5 min) overdue: well inside the 200-block audit vote window.
    type MaxAuditSelectionLagBlocks = ConstU32<50>;
    // Verified commitments and audit verdicts feed the rewards pallet
    // directly; Root contribution injection no longer exists.
    type CommitmentObserver = Rewards;
    type AuditCommittee = DposAuditCommittee;
    // P1 (docs/FLPOW_SECURITY.md): per-audit committees are SAMPLED from the
    // bonded verifier pool. DposAuditCommittee above survives only as the
    // bootstrap fallback, and only until the pool first reaches
    // MinAuditCommitteeSize — after that the latch closes it permanently.
    type MaxAuditCommittee = ConstU32<7>;
    // S3.3: a challenge committee must be larger than the original one.
    // 2x the largest original committee (7), so a captured 7-member verdict
    // needs 14 independent verifiers to overturn it.
    type MaxChallengeCommittee = ConstU32<14>;
    type MinAuditCommitteeSize = ConstU32<7>;
    type AuditVoteDeadlineBlocks = ConstU32<200>;
    // First half of the 200-block window is commit-only; reveals are accepted
    // only during the second half, after every member's choice is sealed.
    type AuditCommitPhaseBlocks = ConstU32<100>;
    /// P2b: `m` = 3 of `k` steps re-executed per audit — 0.6% of a k=500
    /// round, which is what makes a high audit rate affordable.
    type AuditedStepsPerRound = ConstU32<AUDITED_STEPS_PER_ROUND>;
    // Legacy S4 cohort telemetry constants, inert since runtime spec 39.
    // Retained in metadata/configuration compatibility only.
    type MaxCohortZX100 = ConstU32<350>;
    type CohortMadFloorBps = ConstU16<100>;
    // Historical minimum cohort size; no spec-39 security decision uses it.
    type MinCohortSize = ConstU32<5>;
    // S3.3 verdict fraud proofs (docs/FLPOW_SECURITY.md). The window must
    // exceed the time an independent party needs to re-execute the revealed
    // material, or the fraud proof is theoretical: 600 blocks = ~30 min.
    type ChallengeWindowBlocks = ConstU32<600>;
    // The second opinion has to be harder to capture than the first.
    type ChallengeCommitteeMultiplier = ConstU32<2>;
    // One retry rotates the independently sampled committee after an
    // inconclusive first attempt; the second inconclusive finalizes the
    // provisional base verdict so evidence cannot be held forever.
    type MaxChallengeAttempts = ConstU32<2>;
    // A costless wrong challenge griefs every honest committee; an
    // overturned verdict is worse, so it costs more.
    type FailedChallengeSlashBps = ConstU32<1_000>;
    type WrongVerdictSlashBps = ConstU32<2_000>;
    type MissedRevealSlashBps = ConstU32<500>;
    // Spec 52: production rewards applies the shared offence schedule.
    // This 10% fallback also prevents a cheaper miss in standalone observers.
    type MissedAuditRevealSlashBps = ConstU32<1_000>;
    type MaxAuditVotes = ConstU32<32>;
    // Epochs settle quickly (operator loop); keep 2 rounds of history before
    // permissionless pruning may reclaim the bounded buffers.
    type PruneRetentionEpochs = ConstU32<2>;
    // M7: conservative on-chain declared-policy ceiling of epsilon 100.0
    // (milli-units) per (worker, task) at the fixed delta 1e-5. Dev/local chain
    // specs disable it via `dpBudgetLimitMilli: 0`; the Python RDPAccountant
    // maintains a local RDP projection. Neither counter attests execution.
    // The default worker policy (sigma 0.8, 50 steps) costs ~81.5 epsilon
    // under this intentionally coarse no-subsampling bound, so 100 permits
    // one default round while still enforcing exhaustion thereafter.
    //
    // MED-2: "~1 round per task" is the INTENDED conservative upper bound
    // for the runtime default — a deliberate anti-abuse ceiling, not an
    // oversight. The public testnet chain spec raises it via the genesis flag
    // (`dpBudgetLimitMilli: 300_000`, ~3 default rounds) while keeping the
    // exhaustion guarantee; multi-round tasks beyond that are a per-chain
    // deployment decision, not a runtime default.
    type MaxDpBudgetMilli = ConstU64<100_000>;
    // spec 46: an empty epoch must live ~5 min (10 default round
    // intervals) before the permissionless skip may advance it — long
    // enough for honest workers to land a first commitment, short enough
    // that a deadlock-rescue crank is not a DoS vector.
    type EmptyEpochGraceBlocks = ConstU32<100>;
    // Spec 57 (ADR 0094): up to 32 worker-signed commitments per batch
    // (half the per-task verified-commitment bound), signed with the same
    // `MultiSignature` the workers' accounts already use for extrinsics.
    type MaxBatchLeaves = ConstU32<32>;
    type LeafSignature = Signature;
    #[cfg(feature = "runtime-benchmarks")]
    type BenchmarkHelper = BatchLeafBenchmarkHelper;
}

/// Spec 57 benchmarks: sr25519 worker keys held in the benchmark keystore.
#[cfg(feature = "runtime-benchmarks")]
pub struct BatchLeafBenchmarkHelper;

#[cfg(feature = "runtime-benchmarks")]
const BATCH_BENCH_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"flbb");

#[cfg(feature = "runtime-benchmarks")]
impl pallet_fl_pow::BatchBenchmarkHelper<AccountId, Signature> for BatchLeafBenchmarkHelper {
    fn worker(index: u32) -> AccountId {
        let seed = alloc::format!("//fl-pow-batch-bench-{index}");
        let public = sp_io::crypto::sr25519_generate(BATCH_BENCH_KEY_TYPE, Some(seed.into_bytes()));
        AccountId::from(public)
    }

    fn sign(who: &AccountId, message: &[u8]) -> Signature {
        let raw: &[u8; 32] = who.as_ref();
        let public = sp_core::sr25519::Public::from_raw(*raw);
        MultiSignature::Sr25519(
            sp_io::crypto::sr25519_sign(BATCH_BENCH_KEY_TYPE, &public, message)
                .expect("benchmark keystore holds the worker key"),
        )
    }
}

/// Settlement gate wiring: V2 contributions for epoch E only settle once the
/// aggregation round that aggregated epoch E is `Finalized`. The trait lives
/// in flchain-rewards and the storage in flchain-aggregation; this runtime
/// adapter keeps the two crates dependency-free of each other.
pub struct AggregationRoundFinalized;
impl pallet_rewards::RoundFinalizedProvider for AggregationRoundFinalized {
    fn is_finalized(task_id: pallet_task_registry::TaskId, epoch: u32) -> bool {
        !Aggregation::aborted_audit_epoch(task_id, epoch)
            && Aggregation::is_epoch_round_finalized(task_id, epoch)
    }

    fn is_terminal_failure(task_id: pallet_task_registry::TaskId, epoch: u32) -> bool {
        Aggregation::aborted_audit_epoch(task_id, epoch)
            || Aggregation::is_epoch_round_terminal_failure(task_id, epoch)
    }
}

/// Legacy V2.0 sketch-status authorization: only the live round leader of a
/// shard the worker committed to, for a worker without V2.1 vector metadata.
pub struct AggregationLegacySketchReporter;
impl pallet_rewards::LegacySketchReporterProvider<AccountId> for AggregationLegacySketchReporter {
    fn is_authorized(
        task_id: pallet_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
        reporter: &AccountId,
    ) -> bool {
        Aggregation::is_legacy_sketch_reporter(task_id, epoch, worker, reporter)
    }
}

/// Reward escrow wiring: a contribution cannot settle while FL-PoW is still
/// resolving its delayed audit draw or while any scheduled/provisional audit
/// for that worker and training epoch remains open.
pub struct FlPowAuditFinality;
impl pallet_rewards::AuditFinalityProvider<AccountId> for FlPowAuditFinality {
    fn has_unresolved(epoch: u32, worker: &AccountId) -> bool {
        FlPow::has_unresolved_audit_work(epoch, worker)
    }
}

/// Loss-delta wiring (spec 14): the rewards ContributionWeight performance
/// term reads the attestation committee's median `report_round_loss` value
/// for the epoch's finalized round.
pub struct AggregationRoundLoss;
impl pallet_rewards::RoundLossProvider for AggregationRoundLoss {
    fn loss_delta_milli(task_id: pallet_task_registry::TaskId, epoch: u32) -> Option<i32> {
        Aggregation::epoch_round_loss_delta(task_id, epoch)
    }
}

/// S5 wiring: the ContributionWeight performance term is scaled by THIS
/// worker's leave-one-out alignment, which is what turns the α = 0.6 term
/// from a per-round constant into a per-worker signal.
pub struct AggregationAlignment;
impl pallet_rewards::AlignmentProvider<AccountId> for AggregationAlignment {
    fn alignment_bps(
        task_id: pallet_task_registry::TaskId,
        epoch: u32,
        worker: &AccountId,
    ) -> Option<i32> {
        Aggregation::worker_alignment_bps(task_id, epoch, worker)
    }

    fn consume_alignment(task_id: pallet_task_registry::TaskId, epoch: u32) {
        Aggregation::consume_round_alignment(task_id, epoch);
    }
}

parameter_types! {
    /// Stable sovereign account that custody-holds every backed reward unit.
    pub const RewardPotPalletId: PalletId = PalletId(*b"fl/rewar");
}

impl pallet_rewards::Config for Runtime {
    type RewardsActive = compute_governance::RewardsActiveGate;
    // Spec 55 (ADR 0092): with storage priced, one recipient declares about
    // 29 ms, so 32 per batch (~937 ms) would exceed a normal extrinsic. 16
    // (~470 ms) fits; larger `max_recipients` arguments are clamped to it.
    type MaxRewardRecipients = ConstU32<16>;
    type MaxSlashHistory = ConstU32<16>;
    type Currency = Balances;
    type RewardPalletId = RewardPotPalletId;
    type RewardMaturityDelay = ConstU64<REWARD_MATURITY_DELAY_BLOCKS>;
    type MaxMatureRewardsPerCall = ConstU32<MAX_MATURE_REWARDS_PER_CALL>;
    // Reward units drawn from a task's escrow per verified commitment.
    type BaseRewardPerCommitment = ConstU128<100>;
    type RoundFinalized = AggregationRoundFinalized;
    type AuditFinality = FlPowAuditFinality;
    // Spec 14 scoring inputs: self-reported samples cap and the loss-delta
    // clip bound (milli-units; ±1.000 in loss units).
    type MaxSamplesPerCommitment = ConstU32<4_096>;
    type MaxLossDeltaMilli = ConstU32<1_000>;
    type RoundLoss = AggregationRoundLoss;
    type Alignment = AggregationAlignment;
    type ChainEpoch = DposEpochProvider;
    type LegacySketchReporter = AggregationLegacySketchReporter;
}

// Reward funding crosses the task-registry/rewards pallet boundary as a real
// currency imbalance. Keep that boundary mechanically type-safe: changing
// either pallet to a different currency makes the runtime fail to compile
// instead of silently creating a pot that cannot receive task escrow.
fn assert_reward_and_task_registry_currency_match<T>()
where
    T: pallet_rewards::Config
        + pallet_task_registry::Config<Currency = <T as pallet_rewards::Config>::Currency>,
{
}

const _: fn() = assert_reward_and_task_registry_currency_match::<Runtime>;

pub type Executive = frame_executive::Executive<
    Runtime,
    Block,
    frame_system::ChainContext<Runtime>,
    Runtime,
    AllPalletsWithSystem,
>;

#[cfg(feature = "runtime-benchmarks")]
mod benches {
    frame_benchmarking::define_benchmarks!(
        [pallet_dpos, Dpos]
        [pallet_fl_pow, FlPow]
        [pallet_task_registry, TaskRegistry]
        [pallet_aggregation, Aggregation]
    );
}

impl_runtime_apis! {
    impl sp_api::Core<Block> for Runtime {
        fn version() -> RuntimeVersion {
            VERSION
        }

        fn execute_block(block: <Block as BlockT>::LazyBlock) {
            Executive::execute_block(block);
        }

        fn initialize_block(header: &<Block as BlockT>::Header) -> sp_runtime::ExtrinsicInclusionMode {
            Executive::initialize_block(header)
        }
    }

    impl sp_api::Metadata<Block> for Runtime {
        fn metadata() -> OpaqueMetadata {
            OpaqueMetadata::new(Runtime::metadata().into())
        }

        fn metadata_at_version(version: u32) -> Option<OpaqueMetadata> {
            Runtime::metadata_at_version(version)
        }

        fn metadata_versions() -> Vec<u32> {
            Runtime::metadata_versions()
        }
    }

    impl sp_block_builder::BlockBuilder<Block> for Runtime {
        fn apply_extrinsic(extrinsic: <Block as BlockT>::Extrinsic) -> ApplyExtrinsicResult {
            Executive::apply_extrinsic(extrinsic)
        }

        fn finalize_block() -> <Block as BlockT>::Header {
            Executive::finalize_block()
        }

        fn inherent_extrinsics(data: sp_inherents::InherentData) -> Vec<<Block as BlockT>::Extrinsic> {
            data.create_extrinsics()
        }

        fn check_inherents(
            block: <Block as BlockT>::LazyBlock,
            data: sp_inherents::InherentData,
        ) -> sp_inherents::CheckInherentsResult {
            data.check_extrinsics(&block)
        }
    }

    impl sp_transaction_pool::runtime_api::TaggedTransactionQueue<Block> for Runtime {
        fn validate_transaction(
            source: TransactionSource,
            tx: <Block as BlockT>::Extrinsic,
            block_hash: <Block as BlockT>::Hash,
        ) -> sp_runtime::transaction_validity::TransactionValidity {
            Executive::validate_transaction(source, tx, block_hash)
        }
    }

    impl frame_system_rpc_runtime_api::AccountNonceApi<Block, AccountId, Nonce> for Runtime {
        fn account_nonce(account: AccountId) -> Nonce {
            System::account_nonce(account)
        }
    }

    impl sp_session::SessionKeys<Block> for Runtime {
        fn generate_session_keys(seed: Option<Vec<u8>>) -> Vec<u8> {
            SessionKeys::generate(seed)
        }

        fn decode_session_keys(
            encoded: Vec<u8>,
        ) -> Option<Vec<(Vec<u8>, sp_core::crypto::KeyTypeId)>> {
            SessionKeys::decode_into_raw_public_keys(&encoded)
        }
    }

    impl sp_consensus_grandpa::GrandpaApi<Block> for Runtime {
        fn grandpa_authorities() -> sp_consensus_grandpa::AuthorityList {
            Grandpa::grandpa_authorities()
        }

        fn current_set_id() -> sp_consensus_grandpa::SetId {
            Grandpa::current_set_id()
        }

        fn submit_report_equivocation_unsigned_extrinsic(
            equivocation_proof: sp_consensus_grandpa::EquivocationProof<
                <Block as BlockT>::Hash,
                sp_runtime::traits::NumberFor<Block>,
            >,
            key_owner_proof: sp_consensus_grandpa::OpaqueKeyOwnershipProof,
        ) -> Option<()> {
            let key_owner_proof = key_owner_proof.decode()?;
            Grandpa::submit_unsigned_equivocation_report(equivocation_proof, key_owner_proof)
        }

        fn generate_key_ownership_proof(
            _set_id: sp_consensus_grandpa::SetId,
            authority_id: sp_consensus_grandpa::AuthorityId,
        ) -> Option<sp_consensus_grandpa::OpaqueKeyOwnershipProof> {
            Historical::prove((sp_consensus_grandpa::KEY_TYPE, authority_id))
                .map(|p| p.encode())
                .map(sp_consensus_grandpa::OpaqueKeyOwnershipProof::new)
        }
    }

    impl sp_consensus_aura::AuraApi<Block, AuraId> for Runtime {
        fn slot_duration() -> sp_consensus_aura::SlotDuration {
            sp_consensus_aura::SlotDuration::from_millis(Aura::slot_duration())
        }

        fn authorities() -> Vec<AuraId> {
            pallet_aura::Authorities::<Runtime>::get().into_inner()
        }
    }

    #[cfg(feature = "runtime-benchmarks")]
    impl frame_benchmarking::Benchmark<Block> for Runtime {
        fn benchmark_metadata(extra: bool) -> (
            Vec<frame_benchmarking::BenchmarkList>,
            Vec<frame_support::traits::StorageInfo>,
        ) {
            use frame_benchmarking::BenchmarkList;
            use frame_support::traits::StorageInfoTrait;

            let mut list = Vec::<BenchmarkList>::new();
            list_benchmarks!(list, extra);
            (list, AllPalletsWithSystem::storage_info())
        }

        fn dispatch_benchmark(
            config: frame_benchmarking::BenchmarkConfig,
        ) -> Result<Vec<frame_benchmarking::BenchmarkBatch>, String> {
            use frame_benchmarking::BenchmarkBatch;
            use frame_support::traits::{TrackedStorageKey, WhitelistedStorageKeys};

            let whitelist: Vec<TrackedStorageKey> =
                AllPalletsWithSystem::whitelisted_storage_keys();
            let mut batches = Vec::<BenchmarkBatch>::new();
            let params = (&config, &whitelist);
            add_benchmarks!(params, batches);
            Ok(batches)
        }
    }

    impl sp_genesis_builder::GenesisBuilder<Block> for Runtime {
        fn build_state(json: Vec<u8>) -> sp_genesis_builder::Result {
            genesis_builder_helper::build_state::<RuntimeGenesisConfig>(json)
        }

        fn get_preset(id: &Option<sp_genesis_builder::PresetId>) -> Option<Vec<u8>> {
            genesis_builder_helper::get_preset::<RuntimeGenesisConfig>(id, |name| {
                preset_for_name(name)
            })
        }

        fn preset_names() -> Vec<sp_genesis_builder::PresetId> {
            // Deliberately EMPTY. The dev / local_testnet genesis lives in
            // the node's `chain_spec.rs` (sudo key, endowments, DPoS
            // candidates, session keys). Advertising the standard preset
            // names while serving `RuntimeGenesisConfig::default()` handed
            // tooling a chain with no authorities and no balances — it
            // builds, starts, and can never author a block.
            alloc::vec![]
        }
    }
}

fn preset_for_name(_name: &sp_genesis_builder::PresetId) -> Option<Vec<u8>> {
    // No runtime-embedded presets — see `preset_names`. Use
    // `flchain-node build-spec --chain dev|local|testnet`.
    None
}

#[cfg(any(test, feature = "std"))]
pub fn new_test_ext() -> sp_io::TestExternalities {
    use sp_runtime::BuildStorage;
    // Build the full runtime genesis (session/timestamp/aura/grandpa
    // included) so pallets observe post-genesis-session state; start at
    // block 1 like a live chain.
    let mut genesis = RuntimeGenesisConfig::default();
    // MED-4: the runtime now defaults the permissive flags OFF. The test
    // externalities are a DEV-flavoured chain (unpriced tasks, unattested
    // finalize), so re-opt into the dev posture explicitly, mirroring what
    // `chain_spec::development_config` / `local_testnet_config` do.
    genesis.task_registry.allow_unpriced_tasks = true;
    genesis.task_registry.unbonding_delay_blocks = 0;
    genesis.aggregation.allow_unattested_finalize = true;
    genesis.fl_pow.require_payload_root = false;
    let mut ext: sp_io::TestExternalities =
        genesis.build_storage().expect("runtime storage").into();
    ext.execute_with(|| System::set_block_number(1));
    ext
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use frame_support::{
        assert_noop, assert_ok,
        traits::{Currency, ExistenceRequirement, Get},
    };

    use super::{
        AccountId, Aggregation, Balances, Dpos, FlPow, Rewards, Runtime, RuntimeEvent,
        RuntimeOrigin, System, TaskRegistry, new_test_ext, pallet_aggregation,
        pallet_compute_governance, pallet_rewards,
    };
    use flchain_rewards::SlashReason;
    use flchain_task_registry::{CreateTaskParams, SketchConfig, VerificationProfile};
    use frame_support::BoundedVec;

    fn account(seed: u8) -> AccountId {
        sp_runtime::AccountId32::new([seed; 32])
    }

    /// Seed a minimal legacy (V2.0, `vector_meta = None`) V2Sketch commitment
    /// into fl-pow's verified set so an aggregation round has one on-chain
    /// participant. MED-1 forbids proposing/finalizing a round with zero
    /// verified commitments (an empty round would let a leader mint an
    /// arbitrary `checkpoint_cid`), so wiring tests must seed one the way
    /// the aggregation pallet's own tests register a legacy commitment.
    /// `shard_commitments` only reads `(worker, shard, update_root,
    /// vector_len)` from this storage.
    fn seed_legacy_commitment(worker: AccountId) {
        use flchain_fl_pow::{GradientCommitmentData, GradientCommitmentOf};
        use frame_support::traits::ConstU32;

        let commitment: GradientCommitmentOf<Runtime> = GradientCommitmentData {
            worker,
            task_id: 0,
            shard_index: 0,
            epoch: 1,
            num_samples: 1,
            num_steps: 50,
            dp_sigma_quantized: 0,
            dp_noise_commitment: [0u8; 32],
            vrf_output: Default::default(),
            submitted_at: 0,
            model_hash: [1u8; 32],
            verification_profile: VerificationProfile::V2Sketch,
            update_root: [1u8; 32],
            masked_payload_hash: [0u8; 32],
            params_id: [0u8; 32],
            vector_meta: None,
            dp_policy: None,
            transcript_meta: None,
        };
        let list: BoundedVec<GradientCommitmentOf<Runtime>, ConstU32<80>> =
            BoundedVec::try_from(vec![commitment]).expect("one commitment fits the bound");
        flchain_fl_pow::pallet::VerifiedCommitments::<Runtime>::insert(0, list);
    }

    fn fund(account: &AccountId, amount: u128) {
        let _ = <Balances as Currency<AccountId>>::make_free_balance_be(account, amount);
    }

    fn register_threshold_cohort(primary: &AccountId) {
        for worker in [
            primary.clone(),
            account(90),
            account(91),
            account(92),
            account(93),
        ] {
            fund(&worker, 1_000_000);
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(worker),
                48,
                2_500,
                9_500,
                1,
            ));
        }
    }

    fn v2_sketch_config() -> SketchConfig {
        SketchConfig {
            quantization_bits: 24,
            max_l2_norm_quantized: 10 * (1u128 << 24),
            sketch_dim: 128,
            opened_coords_per_round: 128,
            params_id: [7u8; 32],
            min_worker_stake: 1_000,
        }
    }

    #[test]
    fn runtime_wires_rewards_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            fund(&alice, 2_000);

            assert_noop!(
                Rewards::fund_account(RuntimeOrigin::root(), alice.clone(), 1_000),
                flchain_rewards::Error::<Runtime>::LegacyRewardFundingRetired,
            );

            // Test-only backed seed: runtime wiring sends real currency to
            // the same sovereign account the task-escrow observer uses.
            let pot = Rewards::reward_pot_account();
            assert_ok!(<Balances as Currency<AccountId>>::transfer(
                &alice,
                &pot,
                1_000,
                ExistenceRequirement::AllowDeath,
            ));
            flchain_rewards::ClaimableRewards::<Runtime>::insert(&alice, 1_000);
            flchain_rewards::TotalRewardLiability::<Runtime>::put(1_000);

            assert_ok!(Rewards::slash_account(
                RuntimeOrigin::root(),
                alice.clone(),
                SlashReason::AuditFailure,
                1,
            ));
            assert_eq!(Rewards::claimable_rewards(&alice), 900);
            assert_eq!(Rewards::reward_pot_balance(), 900);
            assert_ok!(Rewards::claim_rewards(
                RuntimeOrigin::signed(alice.clone()),
                900,
            ));
            assert_eq!(Rewards::claimable_rewards(&alice), 0);
            assert_eq!(Rewards::reward_pot_balance(), 0);
        });
    }

    #[test]
    fn halted_epoch_alignment_prunes_without_losing_pre_halt_rewards() {
        use flchain_fl_pow::FlPowObserver;
        use pallet_aggregation::{RoundOutcomeData, RoundPhase, RoundStateData};

        new_test_ext().execute_with(|| {
            let worker = account(1);
            fund(&worker, 100_000);
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(worker.clone()),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: b"alignment".to_vec().try_into().unwrap(),
                    parameter_count: 1_000,
                    num_shards: 1,
                    model_hash: [1; 32],
                    min_train_steps: 50,
                    crt_primes: vec![59].try_into().unwrap(),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: Default::default(),
                },
                10_000,
            ));
            <Rewards as FlPowObserver<AccountId>>::on_verified_commitment(
                0, 1, &worker, 0, 256, 50, true,
            );
            assert!(pallet_rewards::EpochTouchedTasks::<Runtime>::contains_key(1, 0));
            pallet_rewards::EpochSketchStatus::<Runtime>::insert(
                (0, 1, &worker),
                pallet_rewards::SketchVerificationStatus::Verified,
            );
            pallet_compute_governance::RewardsHalted::<Runtime>::put(true);
            <Rewards as FlPowObserver<AccountId>>::on_verified_commitment(
                0, 2, &worker, 0, 256, 50, true,
            );
            <Rewards as FlPowObserver<AccountId>>::on_audit_resolved(0, 2, &worker, true);
            assert!(!pallet_rewards::EpochAuditStats::<Runtime>::contains_key(2, &worker));
            <Rewards as FlPowObserver<AccountId>>::on_audit_resolved(0, 1, &worker, true);
            assert_eq!(Rewards::epoch_audit_stats(1, &worker), (1, 0));
            assert!(!pallet_rewards::EpochTouchedTasks::<Runtime>::contains_key(2, 0));
            pallet_aggregation::Rounds::<Runtime>::insert(
                0, 0,
                RoundStateData {
                    round_id: 3, attempt: 1, phase: RoundPhase::Open,
                    leader: worker.clone(), opened_at: 1, phase_deadline: 10,
                    ended_at: None, seed: None, proposal: None,
                },
            );
            for epoch in [1, 2] {
                let alignment: BoundedVec<_, <Runtime as pallet_aggregation::Config>::MaxAlignmentEntriesPerEpoch> =
                    vec![(0, worker.clone(), 200)].try_into().unwrap();
                pallet_aggregation::RoundAlignment::<Runtime>::insert(0, epoch, alignment);
                pallet_aggregation::FinalizedEpochRounds::<Runtime>::insert(
                    0, epoch,
                    BoundedVec::<_, <Runtime as pallet_aggregation::Config>::MaxTaskShards>::try_from(vec![(0, epoch)]).unwrap(),
                );
                pallet_aggregation::RoundOutcomes::<Runtime>::insert(
                    (0, 0, epoch),
                    RoundOutcomeData {
                        round_id: epoch, shard_index: 0, attempt: 1,
                        leader: worker.clone(), phase: RoundPhase::Settled,
                        proposal: None, finalized_at: Some(1), settled_at: Some(1),
                        ended_at: 1, task_epoch: Some(epoch), loss_report: None,
                    },
                );
                assert_ok!(Aggregation::prune_round(RuntimeOrigin::root(), 0, epoch));
            }
            assert_eq!(Aggregation::worker_alignment_bps(0, 1, &worker), Some(200));
            assert!(!pallet_aggregation::RoundAlignment::<Runtime>::contains_key(0, 2));
            assert_noop!(
                Rewards::settle_epoch_rewards_batch(RuntimeOrigin::signed(worker.clone()), 1, 32),
                pallet_rewards::Error::<Runtime>::RewardsHalted
            );
            pallet_compute_governance::RewardsHalted::<Runtime>::put(false);
            assert_ok!(Rewards::settle_epoch_rewards_batch(
                RuntimeOrigin::signed(worker.clone()), 1, 32
            ));
            assert!(Rewards::pending_reward_balances(&worker) > 0);
            assert!(!pallet_rewards::EpochAuditStats::<Runtime>::contains_key(1, &worker));
            assert!(!pallet_aggregation::RoundAlignment::<Runtime>::contains_key(0, 1));
            assert!(!pallet_rewards::EpochTouchedTasks::<Runtime>::contains_key(1, 0));
        });
    }

    #[test]
    fn runtime_wires_dpos_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            let bob = account(2);
            let carol = account(3);
            fund(&alice, 2_000);
            fund(&bob, 2_000);
            fund(&carol, 2_000);

            // The DPoS election filter (`SessionKeyRegistered`) only admits
            // candidates with session keys on record; give each one a key
            // triple so the manual `run_election` can promote them.
            let dummy_keys = super::SessionKeys {
                aura: sp_core::sr25519::Public::from_raw([1u8; 32]).into(),
                grandpa: sp_core::ed25519::Public::from_raw([2u8; 32]).into(),
            };
            for who in [alice.clone(), bob.clone(), carol.clone()] {
                pallet_session::NextKeys::<super::Runtime>::insert(who, dummy_keys.clone());
            }

            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                alice.clone(),
                1_000,
                8_500,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                bob.clone(),
                1_000,
                9_200,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                carol.clone(),
                1_500,
                2_000,
            ));
            assert_ok!(Dpos::run_election(RuntimeOrigin::root()));

            let delegates = Dpos::active_delegates();
            assert_eq!(delegates.len(), 3);
            assert_eq!(delegates[0], carol);
            assert_eq!(Dpos::delegate_for_slot(4), Some(bob));
        });
    }

    #[test]
    fn runtime_wires_task_registry_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            register_threshold_cohort(&alice);
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(alice.clone()),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 2,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

            let assignments = TaskRegistry::task_assignments(0);
            assert_eq!(assignments.len(), 5);
            assert_eq!(
                assignments
                    .iter()
                    .map(|assignment| assignment.worker_id.clone())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                5,
            );
            assert!(TaskRegistry::shard_has_required_cohort(0, 0));

            // The production runtime must not use task-registry's permissive
            // unit guard. A task-local reward epoch blocks even a third-party
            // finalizer until the cross-pallet state has drained.
            flchain_rewards::UnsettledRewardEpochsByTask::<Runtime>::insert(0, 1);
            assert_ok!(TaskRegistry::request_task_completion(
                RuntimeOrigin::signed(alice),
                0,
            ));
            let complete_after = TaskRegistry::task_completion_request(0)
                .expect("completion request")
                .complete_after;
            System::set_block_number(complete_after);
            assert_noop!(
                TaskRegistry::complete_task(RuntimeOrigin::signed(account(9)), 0),
                flchain_task_registry::Error::<Runtime>::TaskCompletionInFlight,
            );
            for row in &assignments {
                assert_eq!(TaskRegistry::worker_assigned_shards(&row.worker_id), 1);
            }
            flchain_rewards::UnsettledRewardEpochsByTask::<Runtime>::remove(0);
            assert_ok!(TaskRegistry::complete_task(
                RuntimeOrigin::signed(account(9)),
                0,
            ));
            for row in &assignments {
                assert!(
                    !flchain_task_registry::WorkerAssignedShards::<Runtime>::contains_key(
                        &row.worker_id
                    )
                );
            }
        });
    }

    #[test]
    fn capacity_upgrade_hooks_converge_on_drained_legacy_state() {
        use super::pallet_fl_pow;
        use frame_support::traits::{Hooks, StorageVersion};
        use sp_runtime::StateVersion;

        // Simulate the old storage markers, including the pre-55 queue
        // and the pre-56 verifier index. No live assignment is rewritten.
        let mut roots = Vec::new();
        for stepped in [false, true] {
            new_test_ext().execute_with(|| {
                StorageVersion::new(0).put::<FlPow>();
                StorageVersion::new(1).put::<TaskRegistry>();
                flchain_task_registry::VerifierFingerprintIndexBuilt::<Runtime>::kill();
                let worker = account(44);
                fund(&worker, 1_000_000);
                assert_ok!(TaskRegistry::register_worker(
                    RuntimeOrigin::signed(worker.clone()),
                    48,
                    2500,
                    9500,
                    1
                ));
                if stepped {
                    let _ = <FlPow as Hooks<_>>::on_runtime_upgrade();
                    let _ = <TaskRegistry as Hooks<_>>::on_runtime_upgrade();
                }
                let _ = <FlPow as Hooks<_>>::on_runtime_upgrade();
                let _ = <TaskRegistry as Hooks<_>>::on_runtime_upgrade();
                assert_eq!(StorageVersion::get::<FlPow>(), StorageVersion::new(1));
                assert_eq!(
                    StorageVersion::get::<TaskRegistry>(),
                    StorageVersion::new(2)
                );
                assert!(flchain_task_registry::VerifierFingerprintIndexBuilt::<
                    Runtime,
                >::get());
                assert_eq!(TaskRegistry::active_workers().as_slice(), &[worker]);
                assert!(pallet_fl_pow::ArchivedCommitmentEpochs::<Runtime>::get(0).is_empty());
                let root = sp_io::storage::root(StateVersion::V1);
                let _ = <FlPow as Hooks<_>>::on_runtime_upgrade();
                let _ = <TaskRegistry as Hooks<_>>::on_runtime_upgrade();
                assert_eq!(root, sp_io::storage::root(StateVersion::V1));
                roots.push(root);
            });
        }
        assert_eq!(roots[0], roots[1]);
    }

    #[test]
    fn full_queue_uses_320_distinct_slots_and_resumes_after_drain() {
        new_test_ext().execute_with(|| {
            fund(&account(9), 1_000_000);
            for i in 0..=320u32 {
                let mut id = [0xB1; 32];
                id[..4].copy_from_slice(&i.to_le_bytes());
                let worker = AccountId::new(id);
                fund(&worker, 1_000_000);
                if i == 320 {
                    assert_noop!(
                        TaskRegistry::register_worker(
                            RuntimeOrigin::signed(worker),
                            48,
                            2500,
                            9500,
                            1
                        ),
                        flchain_task_registry::Error::<Runtime>::TooManyActiveWorkers
                    );
                } else {
                    assert_ok!(TaskRegistry::register_worker(
                        RuntimeOrigin::signed(worker),
                        48,
                        2500,
                        9500,
                        1
                    ));
                }
            }
            for _ in 0..64 {
                assert_ok!(TaskRegistry::create_task(
                    RuntimeOrigin::signed(account(9)),
                    CreateTaskParams {
                        task_profile: Default::default(),
                        epoch: 1,
                        model_name: BoundedVec::try_from(b"cohort-required".to_vec())
                            .expect("model name"),
                        parameter_count: 1_000,
                        num_shards: 16,
                        model_hash: [2u8; 32],
                        min_train_steps: 8,
                        crt_primes: BoundedVec::try_from(vec![
                            59u64, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
                            131
                        ])
                        .expect("crt primes"),
                        verification_profile: VerificationProfile::V2Sketch,
                        sketch_config: Some(v2_sketch_config()),
                        expected_round_cost: 0,
                        privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                    },
                    10_000,
                ));
            }
            use frame_support::dispatch::GetDispatchInfo;
            let call = super::RuntimeCall::TaskRegistry(
                flchain_task_registry::Call::auto_assign_epoch_tasks {
                    epoch: 1,
                    max_tasks: u32::MAX,
                },
            );
            assert!(call.get_dispatch_info().call_weight.ref_time() > 0);
            assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
                RuntimeOrigin::signed(account(9)),
                1,
                u32::MAX
            ));
            // Only four 16 × 5 tasks fit. Blocked entries rotate, even
            // when a second page has no available worker at all.
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1).len(), 60);
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1)[0], 8);
            assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 8), 0);
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1)[0], 16);
            let mut workers = std::collections::BTreeSet::new();
            for task in 0..4 {
                let rows = TaskRegistry::task_assignments(task);
                assert_eq!(rows.len(), 80);
                assert_eq!(
                    rows.iter()
                        .map(|a| &a.worker_id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
                    80
                );
                for shard in 0..16 {
                    assert_eq!(rows.iter().filter(|a| a.shard_index == shard).count(), 5);
                }
                for row in rows {
                    assert_eq!(TaskRegistry::worker_assigned_shards(&row.worker_id), 1);
                    assert!(workers.insert(row.worker_id));
                }
            }
            assert_eq!(workers.len(), 320);
            for task in 4..64 {
                assert!(TaskRegistry::task_assignments(task).is_empty());
            }
            // Replay the same 320 retained rows as a spec 58 database. Both
            // hooks may run in one block. An exact multiple of the page size
            // requires a final prefix probe before the index becomes usable.
            use flchain_task_registry::WeightInfo as _;
            use frame_support::traits::{Hooks, StorageVersion};
            type Counts = flchain_task_registry::WorkerAssignedShards<Runtime>;
            type Weights = flchain_task_registry::weights::SubstrateWeight<Runtime>;
            for worker in &workers {
                Counts::remove(worker);
            }
            StorageVersion::new(1).put::<TaskRegistry>();
            let first = <TaskRegistry as Hooks<_>>::on_runtime_upgrade();
            assert_eq!(Counts::iter().count(), 160);
            let full_page = <TaskRegistry as Hooks<_>>::on_initialize(1);
            assert_eq!(Counts::iter().count(), 320);
            assert_eq!(
                StorageVersion::get::<TaskRegistry>(),
                StorageVersion::new(1)
            );
            assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 8), 0);
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1)[0], 16);
            let last = <TaskRegistry as Hooks<_>>::on_initialize(2);
            assert_eq!(
                StorageVersion::get::<TaskRegistry>(),
                StorageVersion::new(2)
            );
            let idle = <TaskRegistry as Hooks<_>>::on_initialize(3);
            assert!(idle.ref_time() > 0 && idle.proof_size() >= 4096);
            assert_eq!(
                full_page,
                Weights::migrate_assignments(2, 80).saturating_add(idle.saturating_mul(2))
            );
            assert_eq!(full_page, last);
            assert!(full_page.all_lte(first));
            for worker in &workers {
                assert_eq!(TaskRegistry::worker_assigned_shards(worker), 1);
            }
            let creator = RuntimeOrigin::signed(account(9));
            assert_ok!(TaskRegistry::request_task_completion(creator.clone(), 0));
            let ready = TaskRegistry::task_completion_request(0)
                .unwrap()
                .complete_after;
            assert_noop!(
                TaskRegistry::assign_task(creator.clone(), 4),
                flchain_task_registry::Error::<Runtime>::NotEnoughWorkers
            );
            System::set_block_number(ready);
            assert_ok!(TaskRegistry::complete_task(
                RuntimeOrigin::signed(account(8)),
                0
            ));
            assert_eq!(
                flchain_task_registry::WorkerAssignedShards::<Runtime>::iter().count(),
                240
            );
            assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 8), 1);
            assert_eq!(TaskRegistry::task_assignments(16).len(), 80);
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1).len(), 59);
            // Advertising two additional slots each allows a full page.
            // Retain all prior reservations while updating the declarations.
            for who in &workers {
                assert_eq!(TaskRegistry::worker_assigned_shards(who), 1);
                assert_ok!(TaskRegistry::register_worker(
                    RuntimeOrigin::signed(who.clone()),
                    48,
                    2500,
                    9500,
                    3
                ));
                assert_eq!(TaskRegistry::worker_assigned_shards(who), 1);
            }
            let started = std::time::Instant::now();
            assert_ok!(TaskRegistry::auto_assign_epoch_tasks(creator, 1, u32::MAX));
            std::println!(
                "native test externalities, 320 workers x 8 tasks x 80 new placements: {:?}",
                started.elapsed()
            );
            assert_eq!(TaskRegistry::pending_tasks_by_epoch(1).len(), 51);
            for who in workers {
                assert_eq!(TaskRegistry::worker_assigned_shards(who), 3);
            }
        });
    }

    #[test]
    fn runtime_threshold_cohort_assignment_is_atomic_and_retryable() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            let bob = account(2);
            for worker in [alice.clone(), bob, account(4), account(5)] {
                fund(&worker, 1_000_000);
                assert_ok!(TaskRegistry::register_worker(
                    RuntimeOrigin::signed(worker),
                    48,
                    2_500,
                    9_500,
                    1,
                ));
            }
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(alice),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: BoundedVec::try_from(b"cohort-required".to_vec())
                        .expect("model name"),
                    parameter_count: 1_000,
                    num_shards: 1,
                    model_hash: [2u8; 32],
                    min_train_steps: 8,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));

            assert_noop!(
                TaskRegistry::assign_task(RuntimeOrigin::root(), 0),
                flchain_task_registry::Error::<Runtime>::NotEnoughWorkers,
            );
            assert_eq!(
                TaskRegistry::tasks(0).expect("task remains present").status,
                flchain_task_registry::TaskStatus::Pending,
            );
            assert!(TaskRegistry::task_assignments(0).is_empty());

            // The permissionless automatic path also leaves the task Pending
            // and retries it after capacity changes; it never stores a
            // four-holder partial cohort.
            assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
                RuntimeOrigin::signed(account(9)),
                1,
                8,
            ));
            assert_eq!(
                TaskRegistry::tasks(0).expect("task remains pending").status,
                flchain_task_registry::TaskStatus::Pending,
            );
            assert!(TaskRegistry::task_assignments(0).is_empty());

            let carol = account(3);
            fund(&carol, 1_000_000);
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(carol),
                48,
                2_500,
                9_500,
                1,
            ));
            assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
                RuntimeOrigin::signed(account(9)),
                1,
                8,
            ));
            assert_eq!(
                TaskRegistry::tasks(0)
                    .expect("task becomes assigned")
                    .status,
                flchain_task_registry::TaskStatus::Assigned,
            );
            assert_eq!(TaskRegistry::task_assignments(0).len(), 5);
        });
    }

    #[test]
    fn runtime_wires_aggregation_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            let aggregator = account(4);
            fund(&aggregator, 1_000_000);
            register_threshold_cohort(&alice);
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(alice.clone()),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
            assert_ok!(TaskRegistry::bond_aggregator(
                RuntimeOrigin::signed(aggregator.clone()),
                Some(b"aggregator:8080".to_vec()),
            ));
            // MED-1: an empty round can no longer be proposed — seed one
            // verified legacy commitment for (task 0, epoch 1, shard 0) so
            // the round has an on-chain participant to anchor the checkpoint.
            seed_legacy_commitment(alice.clone());

            // Permissionless crank opens round 1; the single bonded
            // aggregator leads it through to unattested finalization
            // (dev-chain genesis default allows the Phase-2 bridge).
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(alice.clone()),
                0
            ));
            assert_ok!(Aggregation::close_commits(
                RuntimeOrigin::signed(aggregator.clone()),
                0
            ));
            assert_ok!(Aggregation::finalize_seed(
                RuntimeOrigin::signed(aggregator.clone()),
                0
            ));
            assert_ok!(Aggregation::propose_aggregate(
                RuntimeOrigin::signed(aggregator),
                0,
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                b"bafy-checkpoint".to_vec(),
                [4u8; 32],
            ));
            assert_ok!(Aggregation::finalize_unattested(
                RuntimeOrigin::signed(alice),
                0
            ));

            let (round_id, cid) = Aggregation::canonical_checkpoint(0, 0).expect("checkpoint");
            assert_eq!(round_id, 1);
            assert_eq!(cid.to_vec(), b"bafy-checkpoint".to_vec());
            // The finalized round drove the training epoch forward.
            assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);
            // ... and recorded the epoch->round mapping the rewards
            // settlement gate (RoundFinalizedProvider) reads.
            assert!(Aggregation::is_epoch_round_finalized(0, 1));
            assert!(!Aggregation::is_epoch_round_finalized(0, 2));
        });
    }

    #[test]
    fn runtime_wires_fl_pow_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            register_threshold_cohort(&alice);
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(alice.clone()),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 2,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
            // The task needs no RSA public parameters since spec 44
            // (ADR 0055); FlPow storage is reachable through the runtime.
            assert!(FlPow::verified_commitments(0).is_empty());
            assert!(!FlPow::require_transcript());
        });
    }

    /// M7 / M8 CI assertion: a production-flavored genesis policy
    /// (`allow_unattested_finalize = false`, payload root required, DP budget
    /// enabled) accepts a priced V2 task with no RSA public parameters and
    /// refuses the unattested finalization bridge. The demo-parameter and
    /// ceremony-binding checks this test used to pin went away with VSS in
    /// spec 44 (ADR 0055).
    #[test]
    fn production_genesis_policy_enforces_m7_invariants() {
        use sp_runtime::BuildStorage;

        let mut genesis = super::RuntimeGenesisConfig::default();
        // Explicit production policy. NOTE: the runtime now defaults ALL of
        // these to the STRICT values (MED-4: the aggregation unattested
        // bridge and task-registry unpriced tasks are off unless genesis opts
        // in), so the fields below pin what a production spec gets —
        // check_prod_spec.py additionally requires the aggregation flag to be
        // PRESENT and false.
        genesis.fl_pow.dp_budget_limit_milli = 100_000;
        genesis.fl_pow.require_payload_root = true;
        genesis.aggregation.allow_unattested_finalize = false;
        let mut ext: sp_io::TestExternalities =
            genesis.build_storage().expect("runtime storage").into();

        ext.execute_with(|| {
            System::set_block_number(1);
            assert!(FlPow::require_payload_root());
            assert!(!Aggregation::allow_unattested_finalize());
            assert_eq!(FlPow::dp_budget_limit_milli(), 100_000);
            let default_round = flchain_fl_pow::round_epsilon_milli(800_000, 50);
            assert!(default_round <= FlPow::dp_budget_limit_milli());
            assert!(default_round > 80_000);

            let alice = account(1);
            fund(&alice, 1_000_000);
            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(alice.clone()),
                48,
                2_500,
                9_500,
                3,
            ));

            let sketch = v2_sketch_config();
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(alice),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![65_537]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(sketch),
                    // MED-4: unpriced tasks (cost 0) are REJECTED under the
                    // strict production posture, so declare a real round cost
                    // within the S8 bound (8 <= 125 with MinWorkerBond 15_000).
                    expected_round_cost: 8,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));

            // The unattested finalization bridge is disabled.
            assert_noop!(
                Aggregation::finalize_unattested(RuntimeOrigin::signed(account(2)), 0),
                flchain_aggregation::Error::<super::Runtime>::UnattestedFinalizeDisabled
            );
        });
    }

    /// spec 46: the RequireTranscript first-epoch deadlock, reproduced across
    /// the real pallet boundaries this tree ships. `commit_task_dataset`
    /// coverage starts at `task.epoch + 1`, so a fresh task's first epoch can
    /// never admit a commitment — every submission is refused as unauditable,
    /// `VerifiedV2CommitmentShards` stays empty, `open_round` cannot mint a
    /// participant set (`ShardWithoutCommitments`), and the epoch barrier
    /// could never complete. `skip_empty_task_epoch` is the designed rescue:
    /// a permissionless crank that advances a provably-empty epoch after its
    /// `EmptyEpochGraceBlocks` window (runtime: 100 blocks), measured from
    /// `TaskEpochStartedAt`.
    #[test]
    fn require_transcript_first_epoch_deadlock_and_empty_epoch_skip_rescue() {
        use codec::Encode;
        use sp_core::{Pair, crypto::VrfSecret};

        new_test_ext().execute_with(|| {
            System::set_block_number(1);
            // Production-flavoured transcript binding plus a resolvable audit
            // policy — the same shape the fl-pow genesis build would write.
            flchain_fl_pow::RequireTranscript::<Runtime>::put(true);
            let policy = flchain_fl_pow::AuditExecutionPolicyData {
                epsilon_quantized: 8_000_000,
                epsilon_scale: 6,
                min_reexecuted_steps: 3,
                model_runtime_fingerprint: [1u8; 32],
                calibration_manifest_hash: [2u8; 32],
            };
            flchain_fl_pow::AuditPolicies::<Runtime>::insert(0u32, policy);
            flchain_fl_pow::AuditPolicyCount::<Runtime>::put(1u32);
            flchain_fl_pow::DefaultAuditPolicy::<Runtime>::put(0u32);

            // One shard needs the five-worker cohort; each worker declares
            // the policy's runtime fingerprint so assignment can place it
            // (ADR 0050).
            let workers = [
                account(70),
                account(71),
                account(72),
                account(73),
                account(74),
            ];
            for worker in &workers {
                fund(worker, 1_000_000);
                assert_ok!(TaskRegistry::register_worker(
                    RuntimeOrigin::signed(worker.clone()),
                    48,
                    2_500,
                    9_500,
                    1,
                ));
                assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
                    RuntimeOrigin::signed(worker.clone()),
                    BoundedVec::try_from(vec![[1u8; 32]]).expect("one fingerprint fits"),
                ));
            }
            // Worker 70 is the submitter: norm record + VRF key.
            let vrf_pair = sp_core::sr25519::Pair::from_seed(&[77u8; 32]);
            assert_ok!(FlPow::update_worker_record(
                RuntimeOrigin::root(),
                workers[0].clone(),
                12_300,
                100,
            ));
            assert_ok!(FlPow::register_vrf_key(
                RuntimeOrigin::signed(workers[0].clone()),
                vrf_pair.public().0,
            ));
            // A bonded aggregator so `open_round` can elect a leader.
            let aggregator = account(9);
            fund(&aggregator, 1_000_000);
            assert_ok!(TaskRegistry::bond_aggregator(
                RuntimeOrigin::signed(aggregator),
                Some(b"aggregator:8080".to_vec()),
            ));

            let creator = account(50);
            fund(&creator, 1_000_000);
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::signed(creator),
                CreateTaskParams {
                    task_profile: Default::default(),
                    epoch: 1,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                    expected_round_cost: 0,
                    privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
                },
                10_000,
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
            assert_eq!(
                flchain_task_registry::TaskEpochStartedAt::<Runtime>::get(0),
                Some(1u64)
            );

            // The worker pre-commits its dataset; by design coverage starts
            // at `task.epoch + 1` = 2, never the current epoch 1.
            assert_ok!(TaskRegistry::commit_task_dataset(
                RuntimeOrigin::signed(workers[0].clone()),
                0,
                [7u8; 32],
                500,
            ));
            assert_eq!(
                TaskRegistry::worker_dataset_commitment(0, workers[0].clone())
                    .expect("dataset commitment")
                    .effective_from_epoch,
                2
            );

            // The deadlock: epoch 1 must produce a verified commitment to
            // advance, but no commitment can ever be admitted against it.
            let build_commitment = |epoch: u32| {
                let submission_context_hash = (
                    b"FLCHAIN-AUDIT-SUBMISSION-CONTEXT-V1".as_slice(),
                    System::parent_hash().as_ref() as &[u8],
                    System::block_number(),
                )
                    .encode()
                    .using_encoded(sp_io::hashing::blake2_256);
                let vrf_input =
                    flchain_fl_pow::construct_vrf_input(0, epoch, 0, &submission_context_hash);
                let vrf_signature = vrf_pair.vrf_sign(&vrf_input.into_sign_data());
                flchain_fl_pow::GradientCommitmentData::<AccountId> {
                    worker: workers[0].clone(),
                    task_id: 0,
                    shard_index: 0,
                    epoch,
                    num_samples: 128,
                    num_steps: 50,
                    dp_sigma_quantized: 800_000,
                    dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
                    vrf_output: flchain_fl_pow::encode_vrf_proof(&vrf_signature),
                    submitted_at: 0,
                    model_hash: [1u8; 32],
                    verification_profile: VerificationProfile::V2Sketch,
                    update_root: [5u8; 32],
                    masked_payload_hash: [6u8; 32],
                    params_id: [7u8; 32],
                    vector_meta: None,
                    dp_policy: Some(flchain_fl_pow::DpPolicyData {
                        sample_rate_milli: 1_000,
                        clip_norm_quantized: 1_000_000,
                        accountant_id: flchain_fl_pow::DP_ACCOUNTANT_ID_RDP,
                    }),
                    transcript_meta: Some(flchain_fl_pow::TrainingTranscriptMetaData {
                        training_commitment: [9u8; 32],
                        transcript_root: [8u8; 32],
                        num_leaves: 50,
                        scale_log2: 16,
                    }),
                }
            };
            assert_noop!(
                FlPow::submit_commitment(
                    RuntimeOrigin::signed(workers[0].clone()),
                    build_commitment(1),
                ),
                flchain_fl_pow::Error::<Runtime>::DatasetCommitmentMissing,
            );
            // Spec 49: the assigned cohort can obtain finalized preparation
            // authority, but zero verified work cannot close commits.
            let assignments = flchain_task_registry::TaskAssignments::<Runtime>::get(0);
            for cohort in [assignments[..4].to_vec(), vec![assignments[0].clone(); 5]] {
                flchain_task_registry::TaskAssignments::<Runtime>::insert(
                    0,
                    BoundedVec::try_from(cohort).unwrap(),
                );
                assert_noop!(
                    Aggregation::crank_round(RuntimeOrigin::signed(account(42)), 0),
                    flchain_aggregation::Error::<Runtime>::ShardWithoutCommitments
                );
                assert!(Aggregation::rounds(0, 0).is_none());
                assert!(Aggregation::epoch_active_shards(0, 1).is_empty());
            }
            flchain_task_registry::TaskAssignments::<Runtime>::insert(0, assignments);
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(account(42)),
                0
            ));
            let bootstrap = Aggregation::rounds(0, 0).unwrap();
            assert_noop!(
                Aggregation::close_commits(RuntimeOrigin::signed(bootstrap.leader), 0),
                flchain_aggregation::Error::<Runtime>::ShardWithoutCommitments,
            );

            // The rescue is gated on the epoch's grace window (runtime: 100
            // blocks from the block-1 assignment stamp).
            assert_noop!(
                FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(account(42)), 0),
                flchain_fl_pow::Error::<Runtime>::EpochGraceNotElapsed,
            );
            System::set_block_number(101);
            let state = Aggregation::rounds(0, 0).unwrap();
            let attempt_limit: u32 =
                <Runtime as flchain_aggregation::Config>::MaxAttemptsPerRound::get();
            let record = flchain_aggregation::AttemptRecordData {
                attempt: state.attempt,
                leader: state.leader,
                reached_phase: state.phase,
                final_phase: flchain_aggregation::RoundPhase::TimedOut,
                opened_at: state.opened_at,
                closed_at: 101,
            };
            flchain_aggregation::AttemptHistory::<Runtime>::insert(
                (0, 0, state.round_id),
                BoundedVec::try_from(vec![record; attempt_limit as usize]).unwrap(),
            );
            assert_noop!(
                FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(account(42)), 0),
                flchain_aggregation::Error::<Runtime>::TooManyAttempts
            );
            flchain_aggregation::AttemptHistory::<Runtime>::remove((0, 0, state.round_id));
            flchain_task_registry::Tasks::<Runtime>::mutate(0, |task| {
                task.as_mut().unwrap().epoch = u32::MAX
            });
            assert_noop!(
                FlPow::skip_empty_task_epoch(RuntimeOrigin::signed(account(42)), 0),
                flchain_task_registry::Error::<Runtime>::EpochOverflow
            );
            flchain_task_registry::Tasks::<Runtime>::mutate(0, |task| {
                task.as_mut().unwrap().epoch = 1
            });
            assert_ok!(FlPow::skip_empty_task_epoch(
                RuntimeOrigin::signed(account(42)),
                0
            ));
            assert_eq!(TaskRegistry::tasks(0).expect("task").epoch, 2);
            assert_eq!(
                Aggregation::rounds(0, 0).unwrap().phase,
                flchain_aggregation::RoundPhase::Closed
            );
            assert_eq!(
                Aggregation::round_outcomes((0, 0, 1)).unwrap().task_epoch,
                Some(1)
            );
            assert!(!Aggregation::is_epoch_round_finalized(0, 1));
            assert!(Aggregation::canonical_checkpoint(0, 0).is_none());
            assert_eq!(
                flchain_task_registry::TaskEpochStartedAt::<Runtime>::get(0),
                Some(101u64)
            );
            assert!(System::events().iter().any(|record| matches!(
                record.event,
                RuntimeEvent::FlPow(flchain_fl_pow::Event::EmptyTaskEpochSkipped {
                    task_id: 0,
                    skipped_epoch: 1,
                    epoch: 2,
                })
            )));

            // Epoch 2 IS covered by the dataset commitment: the worker lands
            // a normal verified V2 commitment, the shard index reports shard
            // 0, and the aggregation cadence can open a real round — the
            // task is unbricked without bypassing the epoch barrier.
            System::set_block_number(111);
            assert_ok!(FlPow::submit_commitment(
                RuntimeOrigin::signed(workers[0].clone()),
                build_commitment(2),
            ));
            assert_eq!(FlPow::v2_commitment_shards(0, 2), vec![0u16]);
            assert_ok!(Aggregation::crank_round(
                RuntimeOrigin::signed(account(42)),
                0
            ));
            assert!(Aggregation::rounds(0, 0).is_some());
            assert_eq!(Aggregation::rounds(0, 0).unwrap().round_id, 2);
        });
    }
}

// Compute admission is opt-in at genesis; production defaults remain disabled.
parameter_types! {
    pub const ComputeEscrowId: PalletId = PalletId(*b"cmp/escr");
    pub const ComputeBondId: PalletId = PalletId(*b"cmp/bond");
    pub const ComputeDisputeId: PalletId = PalletId(*b"cmp/disp");
    pub ComputeRevenueAccount: AccountId = ComputeEconomics::account(pallet_compute_economics::PROTOCOL_REVENUE);
    pub ComputeValidatorRevenueAccount: AccountId = ComputeEconomics::account(pallet_compute_economics::VALIDATOR_FEES);
    pub ComputeRiskAccount: AccountId = PalletId(*b"cmp/risk").into_account_truncating();
    pub const ComputeBudgetId: PalletId = PalletId(*b"cmp/budg");
    pub ComputeGamma: sp_runtime::Permill = sp_runtime::Permill::from_parts(250_000);
    pub ComputeEta: sp_runtime::Permill = compute_governance::delivery_eta();
}
impl pallet_compute_settlement::Config for Runtime {
    type RewardsActive = compute_governance::RewardsActiveGate;
    type Currency = Balances;
    type Enable = compute_governance::ComputeAdmissionGate;
    type EscrowId = ComputeEscrowId;
    type BondId = ComputeBondId;
    type DisputeId = ComputeDisputeId;
    type RevenueAccount = ComputeRevenueAccount;
    type ValidatorRevenueAccount = ComputeValidatorRevenueAccount;
    type RiskAccount = ComputeRiskAccount;
    type Gamma = ComputeGamma;
    type ValidationLiability = ConstU128<1_000_000_000_000>;
    type MaxContractDuration = ConstU64<43_200>;
    type EmergencyOrigin = frame_system::EnsureRoot<AccountId>;
    type MaxPause = ConstU64<43_200>;
}
impl pallet_compute_economics::Config for Runtime {
    type RewardsActive = compute_governance::RewardsActiveGate;
    type Currency = Balances;
    type Policy = compute_governance::ComputeBudgetPolicy;
    type GovernanceOrigin = frame_system::EnsureRoot<AccountId>;
    type PalletId = ComputeBudgetId;
    type BlocksPerYear = ConstU64<5_256_000>;
    type GrantDelay = ConstU64<100_800>;
    type MaxRecipients = ConstU32<64>;
    type Eta = ComputeEta;
    type SettlementEligibility = ComputeDeliveryEligibility;
    type SessionServiceOrigin = frame_system::EnsureRoot<AccountId>;
    type SafetyOrigin = frame_system::EnsureRoot<AccountId>;
    type CompletedSessions = ComputeEconomics;
    type MaxPauseBlocks = ConstU64<43_200>;
}

/// Preserve the elected set and historical proofs; record ended membership only.
pub struct ComputeDposSessionManager;
impl pallet_session::SessionManager<AccountId> for ComputeDposSessionManager {
    fn new_session(index: u32) -> Option<Vec<AccountId>> {
        <Dpos as pallet_session::SessionManager<AccountId>>::new_session(index)
    }
    fn start_session(index: u32) {
        <Dpos as pallet_session::SessionManager<AccountId>>::start_session(index)
    }
    fn end_session(index: u32) {
        ComputeEconomics::record_session_snapshot_or_failure(index, Session::validators());
        <Dpos as pallet_session::SessionManager<AccountId>>::end_session(index)
    }
}
impl pallet_session::historical::SessionManager<AccountId, ()> for ComputeDposSessionManager {
    fn new_session(index: u32) -> Option<Vec<(AccountId, ())>> {
        <Dpos as pallet_session::historical::SessionManager<AccountId, ()>>::new_session(index)
    }
    fn start_session(index: u32) {
        <Dpos as pallet_session::historical::SessionManager<AccountId, ()>>::start_session(index)
    }
    fn end_session(index: u32) {
        ComputeEconomics::record_session_snapshot_or_failure(index, Session::validators());
        <Dpos as pallet_session::historical::SessionManager<AccountId, ()>>::end_session(index)
    }
}
/// V0 commercial review is explicit; only actually paid protocol fees qualify.
/// Runtime eta is zero pending an approved policy. Customer funds never subsidize.
pub struct ComputeDeliveryEligibility;
impl pallet_compute_economics::DeliveryEligibility<AccountId> for ComputeDeliveryEligibility {
    fn finalized_reward(
        job: [u8; 32],
    ) -> Option<pallet_compute_economics::RewardEvidence<AccountId>> {
        let job = sp_core::H256::from(job);
        let fee = ComputeSettlement::eligible_net_fee(job)?;
        let cap = ComputeEta::get().mul_floor(fee);
        if cap == 0 {
            return None;
        }
        let mut compute: alloc::collections::BTreeMap<AccountId, u128> = Default::default();
        let mut audit: alloc::collections::BTreeMap<AccountId, u128> = Default::default();
        for unit in pallet_compute_settlement::JobUnits::<Runtime>::get(job) {
            let unit = pallet_compute_settlement::Units::<Runtime>::get(job, unit)?;
            if unit.state != pallet_compute_settlement::State::Paid {
                continue;
            }
            let map = match unit.terms.service {
                pallet_compute_settlement::ServiceKind::Compute => &mut compute,
                pallet_compute_settlement::ServiceKind::Audit => &mut audit,
                _ => continue,
            };
            let entry = map.entry(unit.terms.beneficiary).or_default();
            *entry = entry.checked_add(unit.terms.price)?;
        }
        let mut rewards: alloc::collections::BTreeMap<AccountId, u128> = Default::default();
        for (roles, parts) in [(compute, 900_000u32), (audit, 100_000u32)] {
            let total = roles
                .values()
                .try_fold(0u128, |sum, v| sum.checked_add(*v))?;
            if total == 0 {
                continue;
            }
            let pool = sp_runtime::Permill::from_parts(parts).mul_floor(cap);
            for (who, amount) in roles {
                let share = sp_runtime::Perquintill::from_rational(amount, total).mul_floor(pool);
                let entry = rewards.entry(who).or_default();
                *entry = entry.checked_add(share)?;
            }
        }
        if rewards.len() > 64 {
            return None;
        }
        Some((
            fee,
            sp_runtime::Permill::one(),
            rewards.into_iter().filter(|(_, v)| *v > 0).collect(),
        ))
    }
}

#[cfg(test)]
mod compute_integration_tests {
    use super::*;
    use codec::Encode;
    use pallet_compute_economics::{BudgetPolicy, CompletedSessions, DeliveryEligibility};

    #[test]
    fn new_compute_indices_preserve_old_runtime_layout() {
        let call = RuntimeCall::ComputeSettlement(pallet_compute_settlement::Call::refund {
            job: sp_core::H256::repeat_byte(1),
        });
        assert_eq!(call.encode()[0], 16);
        let call = RuntimeCall::ComputeEconomics(pallet_compute_economics::Call::fund {
            pool: 0,
            amount: 1,
        });
        assert_eq!(call.encode()[0], 17);
    }

    #[test]
    fn compute_accounts_are_separate_and_production_spending_is_disabled() {
        sp_io::TestExternalities::default().execute_with(|| {
            assert!(!pallet_compute_settlement::Enabled::<Runtime>::get());
            assert_eq!(ComputeEta::get(), sp_runtime::Permill::zero());
            assert_eq!(<() as BudgetPolicy>::principal(0), 0);
            let accounts = [
                ComputeSettlement::escrow_account(),
                ComputeSettlement::bond_account(),
                ComputeSettlement::dispute_account(),
                ComputeSettlement::revenue_account(),
                ComputeValidatorRevenueAccount::get(),
                ComputeRiskAccount::get(),
            ];
            for i in 0..accounts.len() {
                for j in i + 1..accounts.len() {
                    assert_ne!(accounts[i], accounts[j]);
                }
            }
            assert_eq!(
                ComputeSettlement::revenue_account(),
                ComputeEconomics::account(pallet_compute_economics::PROTOCOL_REVENUE)
            );
            assert!(ComputeDeliveryEligibility::finalized_reward([1; 32]).is_none());
        });
    }

    #[test]
    fn failed_session_snapshot_is_visible_and_never_payment_eligible() {
        sp_io::TestExternalities::default().execute_with(|| {
            System::set_block_number(1);
            ComputeEconomics::record_session_snapshot_or_failure(5, Vec::new());
            assert!(<ComputeEconomics as CompletedSessions<AccountId>>::authorities(5).is_none());
            assert!(!System::events().is_empty());
        });
    }
}

#[cfg(test)]
mod anomaly_settlement_tests {
    use super::*;
    use pallet_rewards::RoundFinalizedProvider;
    #[test]
    fn aborted_anomaly_overrides_even_a_completed_epoch_barrier() {
        sp_io::TestExternalities::default().execute_with(|| {
            pallet_aggregation::FinalizedEpochRounds::<Runtime>::insert(
                7u64,
                1u32,
                frame_support::BoundedVec::default(),
            );
            assert!(AggregationRoundFinalized::is_finalized(7, 1));
            pallet_aggregation::AbortedAuditEpochs::<Runtime>::insert(7u64, 1u32, true);
            assert!(!AggregationRoundFinalized::is_finalized(7, 1));
            assert!(AggregationRoundFinalized::is_terminal_failure(7, 1));
        });
    }
}

/// Spec 55 (ADR 0092): with storage priced and weights set from benchmarks,
/// every hot-path call and the audit-queue hook must still fit the block
/// limits at their configured bounds.
#[cfg(test)]
mod weight_budget_tests {
    use super::*;
    use frame_support::{dispatch::DispatchClass, traits::Get, weights::Weight};
    use pallet_aggregation::WeightInfo as AggregationWeights;
    use pallet_fl_pow::WeightInfo as FlPowWeights;

    type FlPowW = pallet_fl_pow::weights::SubstrateWeight<Runtime>;
    type AggW = pallet_aggregation::weights::SubstrateWeight<Runtime>;

    fn max_extrinsic() -> Weight {
        <<Runtime as frame_system::Config>::BlockWeights as Get<
            frame_system::limits::BlockWeights,
        >>::get()
        .get(DispatchClass::Normal)
        .max_extrinsic
        .expect("normal class has a per-extrinsic limit")
    }

    fn ms(weight: Weight) -> u64 {
        weight.ref_time() / 1_000_000_000
    }

    #[test]
    fn global_capacity_charges_bound_db_proof_and_hook_work() {
        use frame_support::dispatch::GetDispatchInfo;
        use pallet_task_registry::WeightInfo as _;
        type W = pallet_task_registry::weights::SubstrateWeight<Runtime>;
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        let page = |max_tasks| {
            RuntimeCall::TaskRegistry(pallet_task_registry::Call::auto_assign_epoch_tasks {
                epoch: 1,
                max_tasks,
            })
            .get_dispatch_info()
            .call_weight
        };
        let full = page(8);
        let one = page(1);
        assert_eq!(full, page(u32::MAX));
        assert_eq!(one, page(0));
        let direct =
            RuntimeCall::TaskRegistry(pallet_task_registry::Call::assign_task { task_id: 0 })
                .get_dispatch_info()
                .call_weight;
        let migration = W::migrate_assignments(2, 80);
        let completion = W::complete_task(80);
        for (charge, reads, writes, keys) in [
            (full, 3 * 320 + 6 * 8, 8 * (80 + 5) + 1, 3 * 320),
            (one, 3 * 320 + 6, 80 + 5, 3 * 320),
            (direct, 3 * 320 + 6, 80 + 5, 3 * 320),
            (migration, 160 + 6, 160 + 2, 160),
            (completion, 80 + 13, 80 + 13, 80),
        ] {
            assert!(charge.ref_time() > db.reads_writes(reads, writes).ref_time());
            assert!(charge.proof_size() >= keys * 4096);
            assert!(charge.all_lte(max_extrinsic()));
        }
        assert!(one.ref_time() < full.ref_time());
        // Two hooks can run in the upgrade block. Charge each page even
        // if no later extrinsic is able to schedule a task in that block.
        let both = migration
            .saturating_mul(2)
            .saturating_add(one.saturating_mul(2));
        assert!(both.all_lte(max_extrinsic()));
        std::println!(
            "manual={direct:?} page={full:?} single={one:?} release={completion:?} migration={migration:?}"
        );
    }

    #[test]
    fn storage_access_is_priced() {
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        assert_eq!(db.read, 25_000_000);
        assert_eq!(db.write, 100_000_000);
    }

    #[test]
    fn hot_path_calls_fit_a_normal_extrinsic() {
        let limit = max_extrinsic();
        let opened = <Runtime as pallet_aggregation::Config>::MaxOpenedCoords::get();
        let clear = <Runtime as pallet_aggregation::Config>::MaxOpeningsClear::get();
        let verifiers = <Runtime as pallet_task_registry::Config>::MaxVerifiers::get();
        let votes = <Runtime as pallet_fl_pow::Config>::MaxAuditVotes::get();
        for (name, weight) in [
            ("submit_commitment", FlPowW::submit_commitment()),
            (
                "submit_commitment_batch",
                FlPowW::submit_commitment_batch(
                    <Runtime as pallet_fl_pow::Config>::MaxBatchLeaves::get(),
                ),
            ),
            ("submit_openings", AggW::submit_openings(opened)),
            ("close_openings", AggW::close_openings()),
            ("propose_aggregate", AggW::propose_aggregate()),
            ("crank_round", AggW::crank_round(clear)),
            (
                "open_audit_challenge",
                FlPowW::open_audit_challenge(
                    verifiers,
                    <Runtime as pallet_fl_pow::Config>::MaxTaskAuditEntries::get(),
                ),
            ),
            ("close_audit", FlPowW::close_audit(votes)),
            (
                "close_audit_challenge",
                FlPowW::close_audit_challenge(
                    votes,
                    <Runtime as pallet_fl_pow::Config>::MaxTaskAuditEntries::get(),
                ),
            ),
            (
                "retry_audit_committee",
                FlPowW::retry_audit_committee(verifiers),
            ),
            ("finalize_settled_audit", FlPowW::finalize_settled_audit()),
        ] {
            assert!(
                weight.all_lte(limit),
                "{name} declares {} ms, over the {} ms normal-extrinsic limit",
                ms(weight),
                ms(limit)
            );
        }
        // A commitment is cheap enough that a block holds well over the
        // former hard cap of 64 commitments.
        let normal = <<Runtime as frame_system::Config>::BlockWeights as Get<
            frame_system::limits::BlockWeights,
        >>::get()
        .get(DispatchClass::Normal)
        .max_total
        .expect("normal class has a total limit");
        let per_block = normal.ref_time() / FlPowW::submit_commitment().ref_time();
        assert!(per_block > 64, "only {per_block} commitments fit a block");
    }

    #[test]
    fn a_full_commitment_batch_costs_well_under_half_a_single_submit_per_leaf() {
        // ADR 0094: the batch spreads the task-level reads and writes over
        // its leaves and replaces the VRF check with one signature check.
        let leaves = <Runtime as pallet_fl_pow::Config>::MaxBatchLeaves::get();
        let batch = FlPowW::submit_commitment_batch(leaves);
        let single = FlPowW::submit_commitment();
        let per_leaf = batch.ref_time() / u64::from(leaves);
        assert!(
            per_leaf.saturating_mul(2) < single.ref_time(),
            "a full batch charges {} us per leaf against {} us for a single submit",
            per_leaf / 1_000_000,
            single.ref_time() / 1_000_000
        );
        // Weight grows with the leaves actually sent.
        assert!(
            FlPowW::submit_commitment_batch(1).ref_time()
                < FlPowW::submit_commitment_batch(leaves).ref_time()
        );
    }

    #[test]
    fn audit_queue_budget_resolves_committee_draws_and_leaves_normal_room() {
        let budget = AuditResolutionBudget::get();
        let committee = FlPowW::audit_queue_base()
            .saturating_add(FlPowW::audit_queue_pin())
            .saturating_add(FlPowW::audit_queue_step())
            .saturating_add(FlPowW::resolve_audit_selection(true))
            .saturating_add(FlPowW::bootstrap_committee());
        assert!(committee.all_lte(budget));
        // At least ten committee draws per block from the hook alone.
        assert!(budget.ref_time() / committee.ref_time() >= 10);
        // A full hook (pin + budget) shares the 1 s block with the normal
        // class: what is left must still hold >= 99 % of the normal class's
        // 750 ms, so the queue cannot crowd out ordinary extrinsics.
        let weights = <<Runtime as frame_system::Config>::BlockWeights as Get<
            frame_system::limits::BlockWeights,
        >>::get();
        let normal = weights
            .get(DispatchClass::Normal)
            .max_total
            .expect("normal total");
        let hook = budget.saturating_add(FlPowW::audit_queue_pin());
        let left = weights
            .max_block
            .ref_time()
            .saturating_sub(weights.base_block.ref_time())
            .saturating_sub(hook.ref_time());
        assert!(
            left.saturating_mul(100) >= normal.ref_time().saturating_mul(99),
            "a full hook leaves {} ms of the {} ms normal class",
            left / 1_000_000_000,
            ms(normal)
        );
    }

    #[test]
    fn closing_an_audit_refunds_to_the_committee_it_had() {
        let votes = <Runtime as pallet_fl_pow::Config>::MaxAuditVotes::get();
        let committee = <Runtime as pallet_fl_pow::Config>::MaxAuditCommittee::get();
        let declared = FlPowW::close_audit(votes);
        let settled = FlPowW::close_audit_settled(committee, committee, 0);
        // The most members that can withhold a reveal and still leave a 2/3
        // quorum, each slashed on the settled path.
        let settled_missed =
            FlPowW::close_audit_settled(votes, votes, votes - (2 * votes).div_ceil(3));
        let inconclusive = FlPowW::close_audit_inconclusive(committee, committee, committee);
        // The declared weight is the worst case and still fits an extrinsic.
        assert!(declared.all_lte(max_extrinsic()));
        assert!(settled.all_lte(declared) && inconclusive.all_lte(declared));
        assert!(settled_missed.all_lte(declared));
        // A normal seven-member close is refunded to a small fraction of it.
        assert!(
            settled.ref_time().saturating_mul(5) < declared.ref_time(),
            "settled close {} ms vs declared {} ms",
            ms(settled),
            ms(declared)
        );
        // A whole settled audit: the reveal of the audited commitment, one
        // commit and one reveal per member, and the refunded close, each with
        // the per-extrinsic base. This is the audit-vote traffic the round
        // estimate in ADR 0092 counts.
        let base = <<Runtime as frame_system::Config>::BlockWeights as Get<
            frame_system::limits::BlockWeights,
        >>::get()
        .get(DispatchClass::Normal)
        .base_extrinsic;
        let per_member = FlPowW::commit_audit_vote()
            .saturating_add(FlPowW::reveal_audit_vote())
            .saturating_add(base.saturating_mul(2));
        let audit = FlPowW::commit_audit_reveal()
            .saturating_add(base)
            .saturating_add(per_member.saturating_mul(u64::from(committee)))
            .saturating_add(settled)
            .saturating_add(base);
        assert!(
            audit.ref_time() < 15_000_000_000,
            "settled audit {} ms",
            ms(audit)
        );
        // Spec 56 (ADR 0093): the committee draw that opens the audit reads
        // one verifier-index entry; before the index it scanned the pool.
        let draw = FlPowW::resolve_audit_selection(true);
        assert!(
            draw.ref_time() < 5_000_000_000,
            "committee draw {} ms",
            ms(draw)
        );
        std::println!(
            "committee draw {} us, unselected {} us",
            draw.ref_time() / 1_000_000,
            FlPowW::resolve_audit_selection(false).ref_time() / 1_000_000
        );
        std::println!(
            "close_audit declared {} ms, settled({committee}) {} ms, inconclusive({committee}) {} ms, whole settled audit {} us",
            ms(declared),
            ms(settled),
            ms(inconclusive),
            audit.ref_time() / 1_000_000
        );
    }

    #[test]
    fn participant_bound_matches_the_aggregation_weights() {
        assert!(
            u64::from(
                <<Runtime as pallet_aggregation::Config>::MaxRoundParticipants as Get<u32>>::get()
            ) <= pallet_aggregation::weights::MAX_PARTICIPANTS
        );
    }

    /// Every call whose declared weight grows with a bound must still fit one
    /// normal extrinsic at the bound the runtime configures, now that storage
    /// access is priced. Calls are measured through their dispatch info with
    /// the largest argument they accept.
    #[test]
    fn bounded_calls_fit_a_normal_extrinsic_at_their_bounds() {
        use frame_support::dispatch::GetDispatchInfo;
        use pallet_dpos::weights::WeightInfo as DposWeights;
        use pallet_task_registry::WeightInfo as TaskWeights;
        type DposW = pallet_dpos::weights::SubstrateWeight<Runtime>;
        type TaskW = pallet_task_registry::weights::SubstrateWeight<Runtime>;
        let limit = max_extrinsic();
        let assignments = <Runtime as pallet_task_registry::Config>::MaxAssignmentsPerTask::get();
        let verified = <Runtime as pallet_fl_pow::Config>::MaxVerifiedCommitmentsPerTask::get();
        let verifiers = <Runtime as pallet_task_registry::Config>::MaxVerifiers::get();
        let votes = <Runtime as pallet_fl_pow::Config>::MaxAuditVotes::get();
        let candidates = <Runtime as pallet_dpos::Config>::MaxCandidates::get();
        let cleanup = <Runtime as pallet_dpos::Config>::MaxDelegationsPerCleanup::get();
        let calls: [(&str, Weight); 14] = [
            (
                "settle_epoch_rewards_batch",
                RuntimeCall::Rewards(pallet_rewards::Call::settle_epoch_rewards_batch {
                    epoch: 1,
                    max_recipients: u32::MAX,
                })
                .get_dispatch_info()
                .call_weight,
            ),
            (
                "mature_rewards",
                RuntimeCall::Rewards(pallet_rewards::Call::mature_rewards {
                    max_items: u32::MAX,
                })
                .get_dispatch_info()
                .call_weight,
            ),
            (
                "auto_assign_epoch_tasks",
                RuntimeCall::TaskRegistry(pallet_task_registry::Call::auto_assign_epoch_tasks {
                    epoch: 1,
                    max_tasks: u32::MAX,
                })
                .get_dispatch_info()
                .call_weight,
            ),
            (
                "assign_task",
                RuntimeCall::TaskRegistry(pallet_task_registry::Call::assign_task { task_id: 0 })
                    .get_dispatch_info()
                    .call_weight,
            ),
            (
                "request_task_completion",
                TaskW::request_task_completion(assignments),
            ),
            ("complete_task", TaskW::complete_task(assignments)),
            ("run_election", DposW::run_election(candidates)),
            (
                "crank_delegation_cleanup",
                DposW::crank_delegation_cleanup(cleanup),
            ),
            (
                "prune_verified_commitments",
                FlPowW::prune_verified_commitments(verified),
            ),
            (
                "prune_audit_results",
                FlPowW::prune_audit_results(
                    <Runtime as pallet_fl_pow::Config>::MaxTaskAuditEntries::get(),
                ),
            ),
            (
                "skip_empty_task_epoch",
                FlPowW::skip_empty_task_epoch(verified).saturating_add(
                    <AggregationEmptyEpochCleanup as pallet_fl_pow::EmptyEpochCleanup>::weight(),
                ),
            ),
            (
                "open_audit_challenge",
                FlPowW::open_audit_challenge(
                    verifiers,
                    <Runtime as pallet_fl_pow::Config>::MaxTaskAuditEntries::get(),
                ),
            ),
            (
                "close_audit_challenge",
                FlPowW::close_audit_challenge(
                    votes,
                    <Runtime as pallet_fl_pow::Config>::MaxTaskAuditEntries::get(),
                ),
            ),
            ("close_audit", FlPowW::close_audit(votes)),
        ];
        let mut over = Vec::new();
        for (name, weight) in calls {
            std::println!("{name}: {} ms", ms(weight));
            if !weight.all_lte(limit) {
                over.push((name, ms(weight)));
            }
        }
        assert!(over.is_empty(), "over the {} ms limit: {over:?}", ms(limit));
    }
}
