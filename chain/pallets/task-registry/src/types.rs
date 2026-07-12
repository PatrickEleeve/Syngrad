use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;
use sp_std::vec::Vec;

pub type TaskId = u64;
pub type ModelHash = [u8; 32];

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
pub struct ModelSpecData<Name> {
    pub name: Name,
    pub parameter_count: u64,
    pub num_shards: u16,
    pub model_hash: ModelHash,
}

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
pub enum TaskStatus {
    Pending,
    Assigned,
    Completed,
    Cancelled,
}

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
pub enum VerificationProfile {
    V1Norm,
    V2Sketch,
}

/// M6 (spec 15) task data-plane profile.
///
/// * `HorizontalAdapterFL` — the default and the only production-claimed
///   profile: workers hold the full (base) model locally and exchange ONLY
///   adapter/update vectors (LoRA weights, sparse deltas). Activations and
///   raw data never leave a worker; the existing privacy claims
///   (docs/PRIVACY.md) apply unchanged.
/// * `ModelParallelExperimental` — pipeline/tensor-parallel training where
///   ACTIVATIONS CROSS NODE BOUNDARIES. This carries a SEPARATE, weaker
///   privacy claim (activations can leak training data to peer shard
///   holders) and is flagged experimental: see docs/THREAT_MODEL.md and
///   docs/COMPAT.md before creating such a task.
///
/// SCALE: appended as the trailing field of [`TrainingTaskData`] /
/// `CreateTaskParams` — pre-spec-15 encoders append `0x00`
/// (`HorizontalAdapterFL`).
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
    Default,
)]
pub enum TaskProfile {
    #[default]
    HorizontalAdapterFL,
    ModelParallelExperimental,
}

/// M3 parameter-admission floor/caps for V2 sketch configs (see
/// docs/V2_DESIGN.md, "Sketch parameter admission"): with `d =
/// min(sketch_dim, vector_len)` uniformly derived opened coordinates, an
/// adversary corrupting a fraction `f` of coordinates escapes the opening
/// audit with probability at most `(1 - f)^d`. `d >= 64` keeps the miss
/// probability under ~0.2% for `f >= 10%` (and the on-chain aggregate-sum
/// equality catches any net deviation at the opened coordinates
/// deterministically).
pub const MIN_V2_SKETCH_DIM: u32 = 64;
/// Cap keeping per-round opening extrinsics bounded. Must stay `<=` the
/// aggregation pallet's `MaxOpenedCoords` runtime constant.
pub const MAX_V2_SKETCH_DIM: u32 = 256;
/// Upper bound on the declared opening budget per round.
pub const MAX_V2_OPENED_COORDS: u32 = 4096;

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
pub struct SketchConfig {
    pub quantization_bits: u16,
    pub max_l2_norm_quantized: u128,
    pub sketch_dim: u32,
    pub opened_coords_per_round: u32,
    pub params_id: [u8; 32],
    pub min_worker_stake: u128,
}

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
pub struct TrainingTaskData<Name, Primes> {
    pub id: TaskId,
    pub epoch: u32,
    pub model_hash: ModelHash,
    pub model: ModelSpecData<Name>,
    pub min_train_steps: u32,
    pub crt_primes: Primes,
    pub status: TaskStatus,
    pub verification_profile: VerificationProfile,
    pub sketch_config: Option<SketchConfig>,
    /// M6 (spec 15): data-plane profile — trailing SCALE append, defaults
    /// to [`TaskProfile::HorizontalAdapterFL`].
    pub task_profile: TaskProfile,
}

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
pub struct WorkerCapabilityData<AccountId> {
    pub worker_id: AccountId,
    pub gpu_memory_gb: u16,
    pub bandwidth_mbps: u32,
    pub reliability_bps: u16,
    pub max_concurrent_shards: u16,
    pub active: bool,
}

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
pub struct ShardAssignmentData<AccountId> {
    pub task_id: TaskId,
    pub worker_id: AccountId,
    pub shard_index: u16,
    pub priority: u32,
}

// NOTE(M2): `RoundRecordData` migrated to the flchain-aggregation pallet
// (superseded by `AggregateProposalData` inside the round state machine).

pub type ModelSpec = ModelSpecData<Vec<u8>>;
pub type TrainingTask = TrainingTaskData<Vec<u8>, Vec<u64>>;
pub type WorkerCapability = WorkerCapabilityData<Vec<u8>>;
pub type ShardAssignment = ShardAssignmentData<Vec<u8>>;
