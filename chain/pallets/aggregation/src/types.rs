use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use flchain_task_registry::{ModelHash, TaskId, VerificationProfile};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

/// Per-task, monotonically increasing aggregation-round counter. Independent
/// of the chain (session) epoch and of the task-registry `task.epoch` training
/// counter: a round may be retried (new `attempt`) or abandoned without ever
/// producing a training epoch advance. Per-shard rounds (spec 21): the
/// counter is per `(task, shard)` — shard 3's round 2 and shard 0's round 2
/// are unrelated rounds.
pub type RoundId = u32;

/// Model-shard index a round aggregates (per-shard rounds, spec 21). Shard 0
/// doubles as the legacy single-shard round: the task-scoped extrinsics
/// without a `shard_index` argument operate on shard 0.
pub type ShardIndex = u16;

/// The on-chain round state machine (M2).
///
/// Happy path (Phase 2 scope):
///   Open → CommitClosed → SeedFinalized → Attesting → Finalized → Settled
///
/// `OpeningsVerified` and `AggregateProposed` are reserved intermediate
/// states: Phase 3 (vector binding) inserts opening verification between
/// `SeedFinalized` and the proposal, and Phase 4 (attestation) splits the
/// proposal from the attestation quorum. Until then `propose_aggregate`
/// moves `SeedFinalized` directly to `Attesting`.
///
/// Failure branches:
///   * `TimedOut`  — an attempt missed its phase deadline (recorded in the
///     attempt history; the live state either retries or closes).
///   * `Retrying`  — logical transition marker: a new attempt was opened
///     after a timeout. The live state of the new attempt is `Open`; the
///     failed attempt is archived as `TimedOut`.
///   * `Challenged` / `Rejected` — reserved for Phase 4 challenge handling.
///   * `Closed`    — the round exhausted `MaxAttemptsPerRound` and produced
///     no finalized aggregate. Terminal.
///
/// States only move forward within an attempt; a retry opens a NEW attempt
/// (fresh `Open` state, incremented `attempt`) and never resumes or rewrites
/// the failed attempt's history.
#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub enum RoundPhase {
    Open,
    CommitClosed,
    SeedFinalized,
    OpeningsVerified,
    AggregateProposed,
    Attesting,
    Finalized,
    Settled,
    TimedOut,
    Challenged,
    Rejected,
    Retrying,
    Closed,
}

impl RoundPhase {
    /// Phases in which the round is still being driven by the leader and is
    /// therefore subject to the per-phase deadline / timeout crank.
    pub fn is_live(&self) -> bool {
        matches!(
            self,
            RoundPhase::Open
                | RoundPhase::CommitClosed
                | RoundPhase::SeedFinalized
                | RoundPhase::OpeningsVerified
                | RoundPhase::AggregateProposed
                | RoundPhase::Attesting
        )
    }

    /// Terminal outcomes of a round (no further phase transitions except
    /// Finalized → Settled bookkeeping).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            RoundPhase::Finalized | RoundPhase::Settled | RoundPhase::Closed
        )
    }
}

/// The leader's aggregate proposal for one round attempt. Stored inside the
/// round state on `propose_aggregate` and copied into the round outcome on
/// finalization. `checkpoint_cid` becomes the task's canonical checkpoint
/// pointer ONLY when the round reaches `Finalized`.
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct AggregateProposalData<Cid> {
    /// Root of the ordered participant (survivor) set.
    pub participant_root: ModelHash,
    /// Root of the full aggregation transcript (chunk payload hashes,
    /// commitment refs, opening bytes, aggregate sketch).
    pub transcript_root: ModelHash,
    /// Hash of the aggregate sketch values at the round's finalized seed.
    pub aggregate_sketch_hash: ModelHash,
    /// Content id of the post-round global model checkpoint (e.g. IPFS CID).
    pub checkpoint_cid: Cid,
    /// Hash of the data-availability manifest (S3/IPFS object list; Phase 6
    /// fills in the manifest format, the binding commitment exists now).
    pub da_manifest_hash: ModelHash,
}

/// Live state of a task's current round attempt.
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct RoundStateData<AccountId, BlockNumber, Cid> {
    pub round_id: RoundId,
    /// Attempt counter, starting at 1. Bumped by the timeout crank; each
    /// attempt deterministically rotates the leader.
    pub attempt: u32,
    pub phase: RoundPhase,
    /// Leader snapshot taken when the attempt was opened. Stable for the
    /// attempt's lifetime even if the bonded-aggregator list changes.
    pub leader: AccountId,
    /// Block at which this attempt was opened.
    pub opened_at: BlockNumber,
    /// Deadline of the CURRENT phase; every successful transition resets it
    /// to `now + PhaseTimeoutBlocks`. Once exceeded, `crank_round` may time
    /// the attempt out.
    pub phase_deadline: BlockNumber,
    /// Block at which the round reached a terminal phase (used as the
    /// baseline for the next round's `target_round_interval_blocks` cadence).
    pub ended_at: Option<BlockNumber>,
    /// Round randomness, set on `finalize_seed`.
    pub seed: Option<[u8; 32]>,
    /// The leader's proposal, set on `propose_aggregate`.
    pub proposal: Option<AggregateProposalData<Cid>>,
}

/// Archived record of one failed attempt (bounded history per round).
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct AttemptRecordData<AccountId, BlockNumber> {
    pub attempt: u32,
    pub leader: AccountId,
    /// The live phase the attempt had reached when it failed.
    pub reached_phase: RoundPhase,
    /// The failure classification (`TimedOut` today; `Challenged`/`Rejected`
    /// from Phase 4).
    pub final_phase: RoundPhase,
    pub opened_at: BlockNumber,
    pub closed_at: BlockNumber,
}

/// Terminal record of a round: `Finalized` (with the winning proposal, later
/// marked `Settled`) or `Closed` (all attempts exhausted).
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct RoundOutcomeData<AccountId, BlockNumber, Cid> {
    pub round_id: RoundId,
    /// Model shard this round aggregated (per-shard rounds, spec 21; 0 for
    /// legacy single-shard tasks). Redundant with the storage key — kept in
    /// the record so archived outcomes are self-describing.
    pub shard_index: ShardIndex,
    /// Attempt that produced this outcome.
    pub attempt: u32,
    pub leader: AccountId,
    /// `Finalized`, `Settled` or `Closed`.
    pub phase: RoundPhase,
    pub proposal: Option<AggregateProposalData<Cid>>,
    pub finalized_at: Option<BlockNumber>,
    pub settled_at: Option<BlockNumber>,
    pub ended_at: BlockNumber,
    /// The task training epoch this round attempted to aggregate:
    /// `task.epoch` observed when either finalization or terminal closure was
    /// recorded. A `Finalized` barrier may then advance the task into
    /// `task_epoch + 1`; a `Closed` outcome retains the unchanged epoch so
    /// completion/reward guards can distinguish a strictly bound terminal
    /// infrastructure failure from missing work. `None` remains possible for
    /// legacy/unattributable records. Mirrors the `FinalizedEpochRounds`
    /// index entry for successful rounds so pruning can drop this shard from
    /// the list (the key itself is kept so the rewards settlement gate still
    /// sees the epoch as finalized).
    pub task_epoch: Option<u32>,
    /// Committee-median loss-delta report for this round (spec 14):
    /// `(loss_delta_milli, validation_set_hash)` where positive delta =
    /// validation loss went DOWN against the canonical checkpoint and the
    /// pinned validation set identified by the hash. Written from
    /// `report_round_loss` medians (reports during `Attesting` are folded
    /// at finalize; reports on a `Finalized` outcome update it in place).
    /// Consumed by the rewards pallet's `RoundLossProvider` performance
    /// term. `None` until the first report.
    pub loss_report: Option<(i32, [u8; 32])>,
}

/// One opened coordinate of a V2.1 vector commitment (M3).
///
/// The coordinate INDEX is intentionally absent: the chain derives the
/// opened indices itself from the finalized round seed + `RoundContext`
/// (see `binding::derive_signed_coordinates`), so a worker cannot choose
/// which coordinates to open. Entries must be submitted in derivation
/// order; entry `k` is verified against derived coordinate `k`.
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct CoordinateOpeningData<Salt, Siblings> {
    /// Signed quantized update value at the derived coordinate
    /// (two's-complement i128 — the fixed V2.1 integer domain).
    pub value: i128,
    /// Per-coordinate salt from the committed leaf
    /// `H(index ‖ value ‖ salt_len ‖ salt)`.
    pub salt: Salt,
    /// Merkle path (bottom-up sibling hashes) to the commitment's
    /// `update_root`.
    pub siblings: Siblings,
}

/// Verified opening record stored per `(task, worker)` for the CURRENT
/// round attempt (superseded records are overwritten on resubmission for a
/// newer attempt and cleared when a new attempt/round opens).
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct OpeningRecordData<Sketch> {
    pub round_id: RoundId,
    pub attempt: u32,
    pub shard_index: u16,
    /// Committed vector length (from the fl-pow V2.1 commitment metadata);
    /// all openings of one round attempt must agree on it.
    pub vector_len: u32,
    /// This worker's sketch contribution: `sign_k * value_k` at each derived
    /// coordinate, in derivation order (i128 wrapping domain).
    pub sketch: Sketch,
}

/// Domain-separation prefix of the canonical proposal binding hash (M4).
///
/// `proposal_hash = blake2_256(FLCHAIN-AGG-PROPOSAL-V1 ‖ round_ctx_hash(32)
/// ‖ participant_root(32) ‖ transcript_root(32) ‖ aggregate_sketch_hash(32)
/// ‖ blake2_256(checkpoint_cid)(32) ‖ da_manifest_hash(32))`, where
/// `round_ctx_hash = RoundContext::hash()` with `shard_id` = the shard the
/// round aggregates (0 for legacy single-shard rounds, so those stay
/// bit-identical) for the proposal's round attempt. Attestation votes bind
/// to this hash, so a
/// swapped proposal (or a retried attempt) invalidates prior votes; a
/// leader-signed alternative hash for the same round attempt is objective
/// conflicting-proposal evidence. Python twin:
/// `flchain_fl.receipts.proposal_binding_hash`.
pub const PROPOSAL_BINDING_DOMAIN: &[u8; 23] = b"FLCHAIN-AGG-PROPOSAL-V1";

/// Domain-separation prefix of conflicting-proposal challenge evidence
/// (spec 45).
///
/// `conflict_evidence_digest = blake2_256(FLCHAIN-AGG-CONFLICT-V1 ‖
/// round_ctx_hash(32) ‖ alternative_proposal_hash(32))`, where
/// `round_ctx_hash = RoundContext::hash()` of the challenged round attempt.
/// Binding the verified message to this attempt's full context means a
/// signature the leader issues for any other purpose — submission receipts
/// (plain sr25519 over a 32-byte digest), threshold-share ACKs — can never
/// be replayed as equivocation evidence, and evidence minted for one
/// attempt cannot be transplanted onto another. Python twin:
/// `flchain_fl.receipts.conflict_evidence_digest`.
pub const CONFLICT_EVIDENCE_DOMAIN: &[u8; 23] = b"FLCHAIN-AGG-CONFLICT-V1";

/// Domain-separation prefix of aggregator submission receipts (M4; V2
/// layout since spec 21 — per-shard rounds).
///
/// `receipt_digest = blake2_256(FLCHAIN-AGG-RECEIPT-V2 ‖ SCALE(worker) ‖
/// SCALE(task_id: u64) ‖ SCALE(shard_index: u16) ‖ SCALE(round_id: u32) ‖
/// SCALE(attempt: u32) ‖ scope(1B: 0 = gradient chunk, 1 = sketch opening) ‖
/// SCALE(index: u32) ‖ payload_hash(32))`. The leader signs this digest
/// (sr25519) in its gRPC `SubmitGradientChunk`/`SubmitSketchOpening`
/// responses; a receipt for a worker absent from the frozen participant set
/// is objective selective-omission evidence. `shard_index` entered the
/// layout (with the V1→V2 domain bump) when rounds became per-shard: two
/// concurrent shard rounds of one task can share `(round_id, attempt)`, so
/// without the shard a receipt issued in one shard's data plane could be
/// replayed as omission evidence against another shard's participant set.
/// Python twin: `flchain_fl.receipts.receipt_digest`.
pub const RECEIPT_DOMAIN: &[u8; 22] = b"FLCHAIN-AGG-RECEIPT-V2";

/// Domain-separation prefix for payload-root-bound chunk receipts (FL
/// protocol v4).
///
/// `receipt_digest_v3 = blake2_256(FLCHAIN-AGG-RECEIPT-V3 ‖
/// protocol_version:u32 LE ‖ SCALE(worker) ‖ task_id:u64 LE ‖
/// shard_index:u16 LE ‖ round_id:u32 LE ‖ attempt:u32 LE ‖ scope:u8 ‖
/// payload_root:[u8; 32] ‖ chunk_index:u32 LE ‖ chunk_hash:[u8; 32])`.
/// The production runtime's `AccountId32` SCALE encoding is exactly the raw
/// 32-byte worker public key. [`RECEIPT_DOMAIN`] deliberately remains V2 so
/// historical evidence keeps its byte-for-byte verification semantics.
/// Python twin: `flchain_fl.receipts.receipt_digest_v3`.
pub const RECEIPT_V3_DOMAIN: &[u8; 22] = b"FLCHAIN-AGG-RECEIPT-V3";

/// Receipt scope discriminants (the `scope` byte of the receipt digest).
pub const RECEIPT_SCOPE_CHUNK: u8 = 0;
pub const RECEIPT_SCOPE_OPENING: u8 = 1;

/// Protocol-6 discriminator for a V3 completion receipt.
///
/// Historical V3 receipts attest one accepted chunk and carry its real chunk
/// index.  Protocol 6 reuses the append-only V3 evidence variant without
/// changing its SCALE layout: `u32::MAX` means that `chunk_hash` is the
/// commitment's full, ordered `masked_payload_hash`, signed only after the
/// complete vector and sketch opening were accepted.  No real chunk can use
/// this index because `chunk_count` is a `u32` and valid indices are strictly
/// smaller than it.
pub const RECEIPT_V6_COMPLETION_INDEX: u32 = u32::MAX;

/// Reason for an on-chain aggregator-bond slash (M4). The basis-point
/// fractions are runtime constants (`Config::*SlashBps`, defaults 30/30/20/2
/// per docs/AGGREGATOR_DECENTRALIZATION.md §3.3).
#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub enum AggregatorSlashReason {
    /// The proposed aggregate failed the on-chain sketch recomputation, or
    /// the attestation committee rejected the proposal by quorum.
    WrongAggregate,
    /// Two leader-signed proposals exist for one (task, round, attempt).
    ConflictingProposal,
    /// A leader-signed receipt exists for a worker omitted from the frozen
    /// participant set.
    SelectiveOmission,
    /// The attempt timed out (withholding); small escalating slash per
    /// occurrence.
    Withholding,
}

/// Evidence payload of `submit_round_challenge` (M4). Only the
/// objectively-verifiable-on-chain subset is represented; wrong aggregates
/// and withholding are detected by the chain itself (sketch recomputation /
/// timeout crank) and need no challenge extrinsic.
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub enum RoundChallengeEvidence<AccountId> {
    /// The current attempt's leader signed a SECOND proposal binding hash
    /// for the same round attempt (see [`PROPOSAL_BINDING_DOMAIN`]). The
    /// chain verifies the leader's sr25519 signature over
    /// `Pallet::conflict_evidence_digest(round_ctx_hash, alternative_proposal_hash)`
    /// — a domain-separated digest that also binds this attempt's
    /// [`RoundContext`] — and that `alternative_proposal_hash` differs from
    /// the stored proposal's binding hash. The domain binding (spec 45)
    /// prevents everyday leader signatures (receipts, threshold shares)
    /// from being replayed as equivocation evidence.
    ConflictingProposal {
        alternative_proposal_hash: [u8; 32],
        signature: [u8; 64],
    },
    /// The current attempt's leader signed a submission receipt (see
    /// [`RECEIPT_DOMAIN`]) for `worker`, but `worker` is absent from the
    /// frozen `RoundParticipants` set after `close_openings`.
    SelectiveOmission {
        worker: AccountId,
        /// [`RECEIPT_SCOPE_CHUNK`] or [`RECEIPT_SCOPE_OPENING`].
        scope: u8,
        /// Chunk index (chunk scope) or 0 (opening scope).
        index: u32,
        payload_hash: [u8; 32],
        signature: [u8; 64],
    },
    /// FL protocol-v4 chunk receipt. Unlike the historical V2 variant, the
    /// leader signature binds both the exact masked-payload Merkle root and
    /// the protocol version, so a valid receipt cannot be transplanted onto
    /// a different committed payload or reinterpreted across versions.
    /// Protocol 6 reserves [`RECEIPT_V6_COMPLETION_INDEX`] and interprets
    /// `chunk_hash` as the complete ordered `masked_payload_hash`; individual
    /// chunk receipts are no longer slashable evidence in that protocol.
    ///
    /// This variant is intentionally appended (SCALE discriminant 2). The
    /// two historical variants retain discriminants 0 and 1 and therefore
    /// remain byte-for-byte decodable. This enum is an extrinsic argument and
    /// is not stored by this pallet, so the additive variant requires no
    /// storage migration.
    SelectiveOmissionV3 {
        worker: AccountId,
        protocol_version: u32,
        payload_root: [u8; 32],
        chunk_index: u32,
        chunk_hash: [u8; 32],
        signature: [u8; 64],
    },
}

/// Domain-separation prefix for [`RoundContext::hash`]. Version-bump the
/// suffix on any layout change of `RoundContext`.
pub const ROUND_CONTEXT_DOMAIN: &[u8; 20] = b"FLCHAIN-ROUND-CTX-V1";

/// Canonical signature / proof / seed domain for everything bound to one
/// aggregation-round attempt (plan Phase 2 item 3).
///
/// Canonical encoding: plain SCALE encoding of the struct with the exact
/// field order below (no lengths are implicit: all fields are fixed-size
/// except none). The canonical binding hash is
///
///   blake2_256( "FLCHAIN-ROUND-CTX-V1" ‖ SCALE(RoundContext) )
///
/// where the 20 domain bytes are prepended raw (fixed-size array, no length
/// prefix). Python reimplementations must reproduce this byte-for-byte;
/// `verification_profile` encodes as the SCALE variant index of
/// `flchain_task_registry::VerificationProfile` (V1Norm = 0x00,
/// V2Sketch = 0x01).
#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
)]
pub struct RoundContext {
    /// `FL_PROTOCOL_VERSION` of the runtime (NOT the Substrate spec_version).
    pub protocol_version: u32,
    /// Genesis block hash of the chain (cross-chain replay separation).
    pub genesis_hash: [u8; 32],
    pub task_id: TaskId,
    pub round_id: RoundId,
    pub attempt: u32,
    pub shard_id: u16,
    pub model_hash: ModelHash,
    /// `SketchConfig::params_id` for V2 tasks; all-zero for V1.
    pub params_id: [u8; 32],
    pub verification_profile: VerificationProfile,
}

impl RoundContext {
    /// Canonical blake2-256 binding hash (see the type-level docs for the
    /// exact byte layout Python must reproduce).
    pub fn hash(&self) -> [u8; 32] {
        (ROUND_CONTEXT_DOMAIN, self).using_encoded(sp_io::hashing::blake2_256)
    }
}
