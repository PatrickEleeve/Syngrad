use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use flchain_task_registry::{ModelHash, TaskId, VerificationProfile};
use scale_info::TypeInfo;
use sp_runtime::{Perbill, RuntimeDebug};
use sp_std::vec::Vec;

pub type VrfOutput = [u8; 32];

/// Legacy `std_norm_quantized` sentinel retained for SCALE/API compatibility.
/// Runtime spec 39 does not give this value audit-selection or other security
/// semantics. See `verification.rs`.
pub const NO_BASELINE_STD_SENTINEL: u128 = 1_000_000_000;

/// Compatibility boundary for pre-spec-39 worker records. Neither this value
/// nor [`NO_BASELINE_STD_SENTINEL`] is used to assess a submitted norm or make
/// a security decision in runtime spec 39.
pub const MAX_WORKER_STD_QUANTIZED: u128 = 1_000_000;

/// VRF proof payload: contains the sr25519 VRF pre-output and proof that bind
/// the audit randomness to the worker's registered public key and the
/// commitment context `(task_id, epoch, shard_index, submission_context_hash)`.
///
/// The final audit bytes are derived on-chain from the pre-output after
/// successful verification.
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
pub struct VrfOutputData {
    /// The sr25519 VRF pre-output, SCALE-encoded into its canonical 32-byte form.
    pub pre_output: [u8; 32],
    /// The sr25519 VRF proof, SCALE-encoded into its canonical 64-byte form.
    pub proof: [u8; 64],
}

impl Default for VrfOutputData {
    fn default() -> Self {
        Self {
            pre_output: [0u8; 32],
            proof: [0u8; 64],
        }
    }
}

/// V2.1 quantization-scheme version implemented by this runtime: signed
/// fixed-point coordinates in the two's-complement i128 domain, encoded as
/// 16-byte big-endian integers inside the salted coordinate Merkle leaves
/// (`fl/flchain_fl/sketch.py` layout; see docs/V2_DESIGN.md "V2.1 on-chain
/// vector binding" for the byte-level spec).
pub const V21_QUANTIZATION_VERSION: u16 = 1;

/// V2.1 vector-commitment metadata (M3). New OPTIONAL surface appended to
/// `GradientCommitmentData` — `None` preserves the historical V2.0 SCALE
/// semantics for decoding and explicitly permissive dev chains. Production
/// enables `RequirePayloadRoot`, which rejects that legacy absence. V1Norm
/// and the existing V2 fields are unchanged.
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
pub struct VectorCommitmentMetaData {
    /// Number of coordinates in the committed update vector — the leaf
    /// count of `update_root` and the modulus of the opening-coordinate
    /// derivation.
    pub vector_len: u32,
    /// Number of ordered transport chunks the masked payload was split
    /// into (chunk size is an off-chain transport parameter).
    pub chunk_count: u32,
    /// Quantization-scheme version; must equal
    /// [`V21_QUANTIZATION_VERSION`].
    pub quantization_version: u16,
    /// Merkle root over the ordered masked-payload chunk hashes.
    /// The `Option` is retained to decode historical commitments without a
    /// stored-type migration. When present it must be non-zero; production
    /// genesis additionally requires presence through `RequirePayloadRoot`.
    pub payload_root: Option<[u8; 32]>,
}

/// DP accountant identifier committed in [`DpPolicyData`]. `1` = the RDP
/// (Renyi) moments accountant (`fl/flchain_fl/dp.py::RDPAccountant`).
pub const DP_ACCOUNTANT_ID_RDP: u8 = 1;

/// Committed DP policy (M7). New OPTIONAL surface appended to
/// [`GradientCommitmentData`] — `None` preserves the legacy attestation
/// preimage `H(seed ‖ sigma)`; `Some` opts the commitment into the extended
/// policy-bound preimage `H(seed ‖ sigma ‖ sample_rate_milli ‖
/// clip_norm_quantized ‖ accountant_id)` (byte-level spec in
/// docs/PRIVACY.md). The fields bind a later reveal to the on-chain declaration;
/// they do not prove that private training actually used the declared policy.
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
pub struct DpPolicyData {
    /// Poisson subsampling rate `q` in milli-units (`round(q * 1000)`),
    /// clamped to `[1, 1000]` by verification.
    pub sample_rate_milli: u32,
    /// Per-sample clipping bound `C` at the worker's 1e6 fixed-point scale
    /// (`fl/flchain_fl/dp.py::DP_CLIP_QUANT_SCALE`). Must be > 0.
    pub clip_norm_quantized: u64,
    /// Accountant type id. Spec 16 accepts [`DP_ACCOUNTANT_ID_RDP`].
    pub accountant_id: u8,
}

/// Proof of Training Transcript binding (P2a of docs/FLPOW_SECURITY.md S1).
/// New OPTIONAL surface appended to [`GradientCommitmentData`] — `None` = a
/// pre-PoTT commitment, which the audit path must treat as **unauditable**
/// (no transcript to spot-check), never as "passes".
///
/// Both fields travel together deliberately: a `transcript_root` without the
/// `training_commitment` that fixes the dataset/model/hyperparameters it was
/// produced under proves nothing, and vice versa. Encoding them as one
/// `Option` makes "exactly one present" unrepresentable rather than a
/// validation rule someone can forget.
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
pub struct TrainingTranscriptMetaData {
    /// `H(data_root ‖ model_root ‖ hyper_hash ‖ H(seed))`
    /// (`fl/flchain_fl/pott.py::training_commitment`).
    ///
    /// Opaque to the pallet by construction: the chain cannot check *which*
    /// `data_root` was folded in. The audit path closes that by resolving
    /// `data_root` from `task-registry::WorkerDatasetCommitments` and
    /// recomputing this value — never by trusting the reveal payload.
    pub training_commitment: [u8; 32],
    /// Merkle root over the per-step transcript leaves
    /// (`pott.py::transcript_leaf`), fixed before the worker learns which
    /// steps the delayed beacon will select.
    pub transcript_root: [u8; 32],
    /// Number of leaves in `transcript_root`. Must equal `num_steps`: the
    /// audit derives step indices modulo this, so a transcript shorter than
    /// the claimed step count would let a worker be paid for `num_steps`
    /// while only ever being probed over the steps it actually recorded.
    pub num_leaves: u32,
    /// Fixed-point exponent `s` used by every `state_hash` in the transcript.
    /// Bound here as well as inside `hyper_hash` so a verifier can parse the
    /// transcript without first reconstructing the hyperparameters.
    /// **Perturbations below `2^-s` are invisible to the hash, so the audit
    /// tolerance ε can never be set below one quantization unit.**
    pub scale_log2: u8,
}

/// Chain-owned PoTT audit-execution policy (FL-002).
///
/// ε is stored as ``epsilon_quantized / 10^epsilon_scale`` so two verifier
/// sidecars with different local environment variables converge on exactly
/// the same on-chain value. The runtime fingerprint and calibration manifest
/// hash bind the policy to a reexecutor implementation and calibration data;
/// a verifier whose fingerprint differs must abstain, not vote PASS/FAIL.
#[derive(
    Clone,
    Copy,
    Default,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    MaxEncodedLen,
    TypeInfo,
    RuntimeDebug,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct AuditExecutionPolicyData {
    pub epsilon_quantized: u64,
    pub epsilon_scale: u32,
    pub min_reexecuted_steps: u16,
    pub model_runtime_fingerprint: [u8; 32],
    pub calibration_manifest_hash: [u8; 32],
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
pub struct GradientCommitmentData<AccountId> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub shard_index: u16,
    pub epoch: u32,
    // Spec 44 (ADR 0055) removed the VSS integer commitment, its range and
    // mod proofs and the `gradient_norm_quantized` telemetry scalar that sat
    // here. Nothing on chain had read them since spec 39 (ADR 0041) and
    // spec 40 (ADR 0047).
    pub num_samples: u32,
    pub num_steps: u32,
    /// Worker-declared DP noise multiplier (sigma), quantized to a fixed
    /// integer scale agreed with the FL worker. Committed on-chain so the
    /// verifier can enforce a minimum-sigma floor and so the value is bound
    /// into the DP noise attestation preimage (see `dp_noise_commitment`).
    pub dp_sigma_quantized: u64,
    pub dp_noise_commitment: [u8; 32],
    pub vrf_output: VrfOutputData,
    pub submitted_at: u64,
    pub model_hash: ModelHash,
    pub verification_profile: VerificationProfile,
    /// V2: salted coordinate Merkle root over the FULL quantized update
    /// vector. Leaf `i` = `H(0x00 ‖ len ‖ (i(8B BE) ‖ value_i(i128 16B BE) ‖
    /// salt_len(4B BE) ‖ salt_i))`, inner nodes `H(0x01 ‖ l ‖ r)` (SHA-256,
    /// odd node paired with itself). With V2.1 metadata present this root is
    /// what `flchain-aggregation::submit_openings` verifies Merkle openings
    /// against; without it (legacy V2.0) it is only checked non-zero.
    pub update_root: [u8; 32],
    pub masked_payload_hash: [u8; 32],
    /// Task parameter-set tag. For V2 tasks it must equal
    /// `SketchConfig::params_id`, which `RoundContext` also binds. Since
    /// spec 44 it is an opaque, creator-chosen non-zero identifier, no longer
    /// derived from RSA public parameters.
    pub params_id: [u8; 32],
    /// V2.1 vector metadata (M3): `Some` opts this commitment into on-chain
    /// opening verification; `None` = legacy V2.0 commitment.
    pub vector_meta: Option<VectorCommitmentMetaData>,
    /// Committed DP policy (M7): `Some` binds the full DP policy into the
    /// `dp_noise_commitment` preimage; `None` = legacy `H(seed ‖ sigma)`
    /// attestation. Trailing optional SCALE append (same pattern as
    /// `vector_meta`).
    pub dp_policy: Option<DpPolicyData>,
    /// PoTT binding (P2a): `Some` makes this round spot-checkable by the
    /// audit committee; `None` = pre-PoTT commitment. Trailing optional
    /// SCALE append.
    pub transcript_meta: Option<TrainingTranscriptMetaData>,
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
pub struct AuditRequestData<AccountId> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub epoch: u32,
    pub shard_index: u16,
    pub audit_score_parts: u32,
    pub requested_at: u64,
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
pub struct AuditSelectionData<AccountId> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub epoch: u32,
    pub shard_index: u16,
    pub vrf_pre_output: [u8; 32],
    pub submitted_at: u64,
    /// P2b: transcript leaf count carried forward from the commitment, so
    /// resolving the delayed beacon can pin the audited step indices without
    /// re-scanning `VerifiedCommitments` (a per-task BoundedVec, not a
    /// per-worker map). `0` = the commitment carried no PoTT binding, which
    /// makes the round unauditable. Trailing SCALE append.
    pub num_leaves: u32,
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
pub struct AuditResultData<AccountId> {
    pub worker: AccountId,
    pub task_id: TaskId,
    pub epoch: u32,
    pub shard_index: u16,
    pub passed: bool,
    pub audit_score_bps: u16,
    pub resolved_at: u64,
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
    /// Legacy telemetry retained for SCALE/storage compatibility. Not training
    /// evidence and not an input to security or reward decisions in spec 39.
    pub avg_norm_quantized: u128,
    /// Legacy norm variability/sentinel field. In spec 39 every value is inert
    /// compatibility telemetry, not onboarding state or an audit override.
    pub std_norm_quantized: u128,
    /// sr25519 public key used for VRF proof verification.
    /// Workers must register this key before submitting commitments.
    pub vrf_public_key: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationContext {
    pub min_train_steps: u32,
    /// Upper bound on the self-reported `num_steps` (`Config::MaxTrainSteps`).
    /// Previously unbounded — see docs/FLPOW_SECURITY.md Slice 0.
    pub max_train_steps: u32,
    pub audit_probability: Perbill,
    /// Legacy configuration retained in the context ABI. Inert since spec 39;
    /// worker-selected norm telemetry is not a security input.
    pub max_norm_deviation_multiplier: u128,
    /// Minimum acceptable declared quantized DP sigma. This validates policy
    /// encoding/accounting but does not prove that the worker added noise.
    pub min_dp_sigma_quantized: u64,
    /// Maximum acceptable quantized DP sigma (`Config::MaxDpSigmaQuantized`).
    /// WITHOUT an upper bound the self-reported sigma is also the DP-billing
    /// input: a worker could declare an absurd sigma (e.g. 80.0) to make the
    /// on-chain per-round epsilon estimate collapse to ~0 while actually
    /// training at a low sigma. Commitments above this cap are rejected, but
    /// the cap still does not prove that the declared noise was applied.
    pub max_dp_sigma_quantized: u64,
    /// Upper bound on the self-reported `num_samples` (`Config::MaxSamplesPerRound`).
    /// `num_samples` becomes the reward-side contribution weight, so it must
    /// be a positive count and cannot be arbitrarily large.
    pub max_samples_per_round: u32,
    /// Per-step sample ceiling for the PoTT step budget
    /// (`Config::MaxBatchSizePerStep`). When `transcript_meta` is present,
    /// `num_leaves` provably equals `num_steps`, so the declared
    /// `num_samples` may not exceed `num_leaves * max_batch_size_per_step`.
    /// The runtime fixes this at the audit reveal budget
    /// (`MAX_AUDIT_RECORDS_PER_ROUND` = 256 records per audited round): a
    /// round whose per-step batch exceeds it could never build a reveal, so
    /// no defensible commitment can claim more samples per step.
    pub max_batch_size_per_step: u32,
    /// Upper bound on the committed vector length (`vector_meta.vector_len`,
    /// `Config::MaxVectorLen`). The sketch only ever opens
    /// `min(sketch_dim, vector_len)` coordinates, so an absurd vector_len
    /// would otherwise be accepted untouched.
    pub max_vector_len: u32,
    /// Domain-separated hash of chain context known at submission verification
    /// time. The pallet derives it from the parent hash and current block
    /// number before checking the worker VRF proof.
    pub block_hash: [u8; 32],
    pub worker_record: Option<WorkerRecord>,
    /// The task_id used to construct the VRF input message.
    pub task_id: u64,
    /// Whether `transcript_meta` is mandatory (P2a `RequireTranscript`).
    /// `false` keeps pre-PoTT commitments acceptable — at the cost of them
    /// being unauditable, which the audit path must score as a failure.
    pub require_transcript: bool,
    /// Whether V2.1 transport metadata and a non-zero masked-payload Merkle
    /// root are mandatory (`RequirePayloadRoot`). A production chain enables
    /// this so the commitment cannot be confirmed before the exact chunk set
    /// is fixed; dev chains may leave it disabled while exercising legacy
    /// V1/V2 fixtures.
    pub require_payload_root: bool,
}

impl Default for VerificationContext {
    fn default() -> Self {
        Self {
            min_train_steps: 50,
            max_train_steps: 500,
            audit_probability: Perbill::from_percent(5),
            max_norm_deviation_multiplier: 3,
            min_dp_sigma_quantized: 0,
            max_dp_sigma_quantized: 5_000_000,
            max_samples_per_round: 1_000_000,
            max_batch_size_per_step: 256,
            max_vector_len: 2_000_000_000,
            block_hash: [9u8; 32],
            worker_record: None,
            task_id: 0,
            require_transcript: false,
            require_payload_root: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub should_audit: bool,
    pub audit_score: Perbill,
}

pub type GradientCommitment = GradientCommitmentData<Vec<u8>>;
pub type AuditRequest = AuditRequestData<Vec<u8>>;
pub type AuditSelection = AuditSelectionData<Vec<u8>>;
pub type AuditResult = AuditResultData<Vec<u8>>;

/// Spec 57 (ADR 0094): one commitment inside a `submit_commitment_batch`,
/// signed by its own worker's account key.
///
/// The worker signs [`crate::batch_leaf_message`] — the genesis hash and the
/// whole commitment, with `submitted_at = 0` and an all-zero `vrf_output`
/// (the batch path carries no VRF proof). Whoever submits the batch cannot
/// change a single field of a leaf without breaking its signature, and the
/// genesis hash stops a leaf from being replayed on another chain.
#[derive(Clone, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo, RuntimeDebug)]
pub struct SignedLeafData<AccountId, Signature> {
    pub commitment: GradientCommitmentData<AccountId>,
    pub signature: Signature,
}
