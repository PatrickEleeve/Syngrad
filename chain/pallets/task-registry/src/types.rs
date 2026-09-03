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
    /// Reserved for a future cancel extrinsic — there is no write point today,
    /// so a task can never actually reach this state. Normal task completion
    /// refunds only the undrawn named-reserve remainder; cancellation policy is
    /// intentionally left undefined until an explicit call is implemented.
    Cancelled,
}

/// Two-phase shutdown boundary for an assigned task.
///
/// New commitments stop immediately at `requested_at`. The creator can
/// reclaim undrawn escrow only at or after `complete_after` and only after the
/// runtime-wired completion guard proves work from `drain_epoch` has drained.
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
pub struct TaskCompletionData<BlockNumber> {
    pub requested_at: BlockNumber,
    pub complete_after: BlockNumber,
    pub drain_epoch: u32,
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
///   adapter/update vectors (LoRA weights, sparse deltas) on the normal training
///   data plane. A selected T1 PoTT audit may disclose a bounded raw record to
///   its authorized verifier committee. Deployments that cannot accept that
///   disclosure must not claim the current T1 production profile; no-record
///   T2/T3 profiles remain future work (see docs/PRIVACY.md).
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

/// S7 privacy tiers (docs/FLPOW_SECURITY.md S7). The trilemma —
/// verifiability vs privacy vs cost — has no universally right answer, so
/// the task creator picks a point on it and workers see the choice before
/// they join. The chain enforces what each tier structurally requires.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Encode,
    Decode,
    DecodeWithMemTracking,
    RuntimeDebug,
    TypeInfo,
    MaxEncodedLen,
    Default,
)]
pub enum PrivacyTier {
    /// T1 — the deployed tier. An audit reveals at most
    /// `MAX_AUDIT_SAMPLE_RECORDS` pre-committed records to the sampled
    /// committee. Cheap (~0.6% overhead), and the leak is bounded, bound to
    /// a pre-commitment, and DP-accounted (docs/PRIVACY.md).
    #[default]
    SpotCheck,
    /// T2 — re-execution inside a TEE at the data holder; only the verdict
    /// and an attestation quote leave the silo. NOT IMPLEMENTED: the chain
    /// has no attestation verifier, so `create_task` REJECTS this tier
    /// rather than accepting a task whose privacy promise nothing enforces.
    Enclave,
    /// T3 — a zero-knowledge proof of step execution. No raw data leaves and
    /// no hardware trust. Infeasible at 7B today; rejected at creation for
    /// the same reason as T2, and tracked as the long-term target.
    ZeroKnowledge,
}

/// M3 parameter-admission floor/caps for V2 sketch configs (see
/// docs/V2_DESIGN.md, "Sketch parameter admission"): with `d =
/// min(sketch_dim, vector_len)` uniformly derived opened coordinates, an
/// adversary corrupting a fraction `f` of coordinates escapes the opening
/// audit with probability at most `(1 - f)^d`. `d >= 64` keeps the miss
/// probability under ~0.2% for `f >= 10%` (and the on-chain aggregate-sum
/// equality catches any net deviation at the opened coordinates
/// deterministically).
/// Deterministic Miller-Rabin primality test for `u64` CRT primes.
///
/// `create_task` runs this instead of the former "composite merely weakens
/// reconstruction" admission rule: a composite CRT prime produced a task that
/// could never receive public parameters, because `set_public_params`
/// (`privacy::PublicParams::validate_structure`) rejects non-prime CRT
/// primes. Rejecting the task at creation is the only state where the
/// mistake is cheap to reverse.
pub fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL_PRIMES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for prime in SMALL_PRIMES {
        if n == prime {
            return true;
        }
        if n.is_multiple_of(prime) {
            return false;
        }
    }

    let mut d = n - 1;
    let mut s = 0u32;
    while d.is_multiple_of(2) {
        d /= 2;
        s += 1;
    }

    // Deterministic bases for n < 2^64 (Jaeschke / Sinclair).
    for base in [2u128, 325, 9_375, 28_178, 450_775, 9_780_504, 1_795_265_022] {
        let base = base % n as u128;
        if base == 0 {
            continue;
        }
        let mut x = pow_mod_u64(base, d, n as u128);
        if x == 1 || x == (n - 1) as u128 {
            continue;
        }
        let mut composite = true;
        for _ in 0..s.saturating_sub(1) {
            x = (x * x) % n as u128;
            if x == (n - 1) as u128 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn pow_mod_u64(mut base: u128, mut exponent: u64, modulus: u128) -> u128 {
    if modulus == 1 {
        return 0;
    }
    let mut result = 1u128;
    base %= modulus;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = (result * base) % modulus;
        }
        exponent >>= 1;
        base = (base * base) % modulus;
    }
    result
}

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
    /// S8: the creator's declared compute cost of one honest round, in bond
    /// units (docs/FLPOW_SECURITY.md S8). Stored so the declaration the
    /// economic safety check was evaluated against stays auditable after the
    /// fact — a check whose input is not recorded cannot be re-derived.
    /// `0` = unpriced (dev/testnet only). Trailing SCALE append.
    pub expected_round_cost: u128,
    /// M6 (spec 15): data-plane profile — trailing SCALE append, defaults
    /// to [`TaskProfile::HorizontalAdapterFL`].
    pub task_profile: TaskProfile,
    /// S7: the privacy tier the creator chose for this task. Makes the
    /// verification/privacy trade-off an EXPLICIT, workers-see-it-before-
    /// joining field instead of an unstated property of the deployment.
    /// Trailing SCALE append; defaults to [`PrivacyTier::SpotCheck`].
    pub privacy_tier: PrivacyTier,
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

/// A legacy dataset commitment retained by a pre-spec-33 replacement.
///
/// Spec 33 makes a `(task, worker)` dataset commitment immutable for the task
/// lifetime because an unavailable historical root is `INCONCLUSIVE`, not
/// worker `FAIL`; allowing another replacement would otherwise let a worker
/// erase the evidence needed by an open audit or fraud challenge. The type and
/// trailing `previous` field remain decodable for existing state.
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
pub struct SupersededDatasetCommitment {
    pub data_root: [u8; 32],
    pub n_records: u32,
    pub effective_from_epoch: u32,
}

/// Per-`(task, worker)` dataset pre-commitment (S2).
///
/// `data_root` is the Merkle root over `H(salt ‖ record_j)` for the worker's
/// local shard; `salt` is worker-chosen and revealed only under audit, so the
/// committed record hashes cannot be dictionary-attacked against a public
/// dataset.
///
/// `effective_from_epoch` is always set to the task's *next* epoch, never the
/// current one. That is the property that makes the commitment meaningful: a
/// worker selected for audit cannot publish a fabricated dataset that
/// retroactively covers the round it is being audited for.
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
pub struct DatasetCommitmentData<BlockNumber> {
    pub data_root: [u8; 32],
    /// Size of the committed shard. Public, and an upper bound on the
    /// `num_samples` a commitment for this task may declare.
    pub n_records: u32,
    /// First task epoch this commitment covers (`task.epoch + 1` at the time
    /// of the call).
    pub effective_from_epoch: u32,
    pub committed_at: BlockNumber,
    /// A pre-spec-33 entry this one replaced. New commitments never populate
    /// this field; it remains in the SCALE layout for compatibility.
    pub previous: Option<SupersededDatasetCommitment>,
}

impl<BlockNumber> DatasetCommitmentData<BlockNumber> {
    /// The `(data_root, n_records)` in force at `epoch`, or `None` if this
    /// worker had not yet committed one — the case an auditor must treat as
    /// "unauditable", never as "passes".
    pub fn resolve_at(&self, epoch: u32) -> Option<([u8; 32], u32)> {
        if epoch >= self.effective_from_epoch {
            return Some((self.data_root, self.n_records));
        }
        match self.previous {
            Some(prev) if epoch >= prev.effective_from_epoch => {
                Some((prev.data_root, prev.n_records))
            }
            _ => None,
        }
    }
}

pub type ModelSpec = ModelSpecData<Vec<u8>>;
pub type TrainingTask = TrainingTaskData<Vec<u8>, Vec<u64>>;
pub type WorkerCapability = WorkerCapabilityData<Vec<u8>>;
pub type ShardAssignment = ShardAssignmentData<Vec<u8>>;
