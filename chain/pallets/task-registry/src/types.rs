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

/// One aggregation round's on-chain anchor (Phase A of
/// docs/AGGREGATOR_DECENTRALIZATION.md): a bonded aggregator's claim of who
/// participated and what was aggregated, making wrong aggregates and
/// censorship provable after the fact.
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
pub struct RoundRecordData<AccountId, BlockNumber, Cid> {
    /// Bonded aggregator identity that posted (and is accountable for) this round.
    pub aggregator: AccountId,
    /// Hash of the ordered participant (survivor) set.
    pub participant_set_hash: ModelHash,
    /// Hash of the full aggregation transcript (chunk payload hashes,
    /// commitment refs, opening bytes, aggregate sketch).
    pub transcript_hash: ModelHash,
    /// Hash of the aggregate sketch values at the round's shared seed.
    pub aggregate_sketch_hash: ModelHash,
    /// Content id of the post-round global model checkpoint (e.g. IPFS CID).
    pub checkpoint_cid: Cid,
    pub submitted_at: BlockNumber,
}

pub type ModelSpec = ModelSpecData<Vec<u8>>;
pub type TrainingTask = TrainingTaskData<Vec<u8>, Vec<u64>>;
pub type WorkerCapability = WorkerCapabilityData<Vec<u8>>;
pub type ShardAssignment = ShardAssignmentData<Vec<u8>>;
