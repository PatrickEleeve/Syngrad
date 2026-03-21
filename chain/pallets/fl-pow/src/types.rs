use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use flchain_task_registry::{ModelHash, TaskId};
use scale_info::TypeInfo;
use sp_runtime::{Perbill, RuntimeDebug};
use sp_std::vec::Vec;

pub type VrfOutput = [u8; 32];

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
pub struct IntegerCommitmentPayloadData<Bytes> {
    pub value: Bytes,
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
pub struct SquareProofPayloadData<Bytes> {
    pub root_commitment: Bytes,
    pub t_root: Bytes,
    pub t_consistency: Bytes,
    pub z_w: Bytes,
    pub z_r: Bytes,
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
pub struct AuxiliaryCommitmentPayloadData<Bytes> {
    pub value: Bytes,
    pub square_proof: SquareProofPayloadData<Bytes>,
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
pub struct RangeProofPayloadData<Bytes> {
    pub claimed_value: u128,
    pub lower: [AuxiliaryCommitmentPayloadData<Bytes>; 4],
    pub upper: [AuxiliaryCommitmentPayloadData<Bytes>; 4],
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
pub struct ModProofPayloadData<Bytes> {
    pub claimed_value: u128,
    pub shard_prime: u64,
    pub shard_residue: u64,
    pub commitment_t: Bytes,
    pub response_zk: Bytes,
    pub response_zr: Bytes,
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
pub struct PublicParamsPayloadData<Bytes> {
    pub rsa_modulus: Bytes,
    pub generator_g: Bytes,
    pub generator_h: Bytes,
    pub threshold: u16,
    pub randomness_bound_l: u64,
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
pub struct GradientCommitmentData<AccountId, Bytes> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub shard_index: u16,
    pub epoch: u32,
    pub gradient_commitment: IntegerCommitmentPayloadData<Bytes>,
    pub range_proof: RangeProofPayloadData<Bytes>,
    pub mod_proof: ModProofPayloadData<Bytes>,
    pub gradient_norm_quantized: u128,
    pub num_samples: u32,
    pub num_steps: u32,
    pub dp_noise_commitment: [u8; 32],
    pub vrf_output: VrfOutput,
    pub submitted_at: u64,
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
pub struct WorkerRecord {
    pub avg_norm_quantized: u128,
    pub std_norm_quantized: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationContext {
    pub min_train_steps: u32,
    pub audit_probability: Perbill,
    pub max_norm_deviation_multiplier: u128,
    pub block_hash: [u8; 32],
    pub worker_record: Option<WorkerRecord>,
}

impl Default for VerificationContext {
    fn default() -> Self {
        Self {
            min_train_steps: 50,
            audit_probability: Perbill::from_percent(5),
            max_norm_deviation_multiplier: 3,
            block_hash: [9u8; 32],
            worker_record: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub should_audit: bool,
    pub audit_score: Perbill,
}

pub type IntegerCommitmentPayload = IntegerCommitmentPayloadData<Vec<u8>>;
pub type RangeProofPayload = RangeProofPayloadData<Vec<u8>>;
pub type ModProofPayload = ModProofPayloadData<Vec<u8>>;
pub type PublicParamsPayload = PublicParamsPayloadData<Vec<u8>>;
pub type GradientCommitment = GradientCommitmentData<Vec<u8>, Vec<u8>>;
