use codec::Encode;
use flchain_task_registry::{TrainingTaskData, VerificationProfile};
use sp_runtime::Perbill;
use thiserror::Error;

use crate::{GradientCommitmentData, VerificationContext, VerificationOutcome, verify_vrf_proof};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerificationError {
    #[error("model hash does not match task")]
    ModelMismatch,
    #[error("verification profile does not match task")]
    VerificationProfileMismatch,
    #[error("V2 sketch metadata is missing")]
    SketchMetadataMissing,
    #[error("V2 sketch metadata is invalid")]
    SketchMetadataInvalid,
    #[error("commitment params_id does not match task sketch config")]
    ParamsIdMismatch,
    #[error("committed DP policy is degenerate")]
    DpPolicyInvalid,
    #[error("V2.1 vector metadata is invalid")]
    VectorMetaInvalid,
    /// P2a: the PoTT binding is structurally unusable — see
    /// `validate_transcript_meta`.
    #[error("training transcript metadata is invalid")]
    TranscriptMetaInvalid,
    /// P2a: this chain requires the PoTT binding and the commitment omitted
    /// it (`RequireTranscript`).
    #[error("training transcript metadata is required on this chain")]
    TranscriptMetaMissing,
    #[error("commitment epoch does not match task epoch")]
    EpochMismatch,
    #[error("worker did not satisfy minimum training steps")]
    InsufficientSteps,
    /// `num_steps` exceeds `MaxTrainSteps` (self-reported and previously
    /// unbounded; see docs/FLPOW_SECURITY.md Slice 0).
    #[error("worker declared more training steps than MaxTrainSteps")]
    ExcessiveSteps,
    #[error("unknown shard index")]
    UnknownShard,
    #[error("DP attestation is missing or all-zero")]
    DpAttestationInvalid,
    #[error("declared DP sigma is below the required minimum")]
    DpSigmaTooLow,
    #[error("declared DP sigma exceeds the maximum allowed")]
    DpSigmaTooHigh,
    #[error("self-reported num_samples is zero or exceeds the per-round maximum")]
    InvalidNumSamples,
    /// `num_samples` exceeds `num_leaves * MaxBatchSizePerStep`: the PoTT
    /// binding fixes the step count, and the audit's reveal budget already
    /// implies the per-step batch ceiling, so the declared sample count
    /// cannot be defended. See ADR 0059.
    #[error("self-reported num_samples exceeds the committed step batch budget")]
    NumSamplesExceedsStepBudget,
    #[error("worker record is missing")]
    WorkerNotRegistered,
    /// Legacy error retained for stable pallet metadata. Spec 39 does not
    /// reject a commitment based on worker-selected norm telemetry.
    #[error("commitment is a statistical anomaly")]
    StatisticalAnomaly,
    #[error("worker has not registered a VRF public key")]
    VrfKeyMissing,
    #[error("VRF proof is invalid")]
    VrfProofInvalid,
}

/// Every check of `verify_commitment` except the VRF proof: the commitment's
/// fields against the task and the chain parameters, and a registered worker
/// record. Spec 57 (ADR 0094): a batched leaf is authenticated by the
/// worker's account signature instead of a VRF proof, so the batch path runs
/// exactly these checks.
pub fn verify_commitment_fields<AccountId, Name, Primes>(
    commitment: &GradientCommitmentData<AccountId>,
    task: &TrainingTaskData<Name, Primes>,
    context: &VerificationContext,
) -> Result<(), VerificationError>
where
    AccountId: Encode,
{
    if commitment.model_hash != task.model_hash {
        return Err(VerificationError::ModelMismatch);
    }
    validate_commitment_profile(
        commitment,
        task,
        context.max_vector_len,
        context.require_payload_root,
    )?;
    if commitment.epoch != task.epoch {
        return Err(VerificationError::EpochMismatch);
    }
    if commitment.num_steps < context.min_train_steps.max(task.min_train_steps) {
        return Err(VerificationError::InsufficientSteps);
    }
    // `num_steps` is self-reported and had NO upper bound: `MaxTrainSteps` was
    // referenced only by difficulty adjustment, never as a submission gate. An
    // unbounded value is a problem beyond implausibility — the Proof of
    // Training Transcript design (docs/FLPOW_SECURITY.md S1) derives audited
    // step indices modulo k, so an absurd k makes the audited fraction m/k
    // vanish. Bound it here.
    if commitment.num_steps > context.max_train_steps {
        return Err(VerificationError::ExcessiveSteps);
    }
    // MED-6: `num_samples` is worker-declared and enters the rewards
    // contribution score, so it must be a positive, bounded count. When a
    // dataset commitment exists, the pallet also caps it by that committed
    // record count before observing the contribution.
    if commitment.num_samples == 0 || commitment.num_samples > context.max_samples_per_round {
        return Err(VerificationError::InvalidNumSamples);
    }
    validate_transcript_meta(commitment, context)?;
    // DP attestation: must be non-zero and have sufficient entropy
    if commitment.dp_noise_commitment.iter().all(|byte| *byte == 0) {
        return Err(VerificationError::DpAttestationInvalid);
    }
    // Require at least 8 distinct byte values to prevent trivial attestations
    let distinct_bytes: usize = {
        let mut seen = [false; 256];
        for byte in commitment.dp_noise_commitment.iter() {
            seen[*byte as usize] = true;
        }
        seen.iter().filter(|&&b| b).count()
    };
    if distinct_bytes < 8 {
        return Err(VerificationError::DpAttestationInvalid);
    }
    // Declared-sigma interval gate (HIGH-3). The value is bound into the
    // attestation and used for deterministic budget accounting, so accepting
    // an absurd declaration would collapse the billed epsilon. This validates
    // policy encoding only; it does not prove the worker actually injected
    // noise or ran DP-SGD.
    if commitment.dp_sigma_quantized < context.min_dp_sigma_quantized {
        return Err(VerificationError::DpSigmaTooLow);
    }
    if commitment.dp_sigma_quantized > context.max_dp_sigma_quantized {
        return Err(VerificationError::DpSigmaTooHigh);
    }
    // M7: when the commitment carries the policy-bound attestation, the
    // committed policy must be non-degenerate. (`None` = legacy preimage.)
    if let Some(policy) = commitment.dp_policy.as_ref()
        && (policy.sample_rate_milli == 0
            || policy.sample_rate_milli > 1_000
            || policy.clip_norm_quantized == 0
            || policy.accountant_id != crate::DP_ACCOUNTANT_ID_RDP)
    {
        return Err(VerificationError::DpPolicyInvalid);
    }

    if commitment.shard_index >= task.model.num_shards {
        return Err(VerificationError::UnknownShard);
    }

    if context.worker_record.is_none() {
        return Err(VerificationError::WorkerNotRegistered);
    }
    Ok(())
}

pub fn verify_commitment<AccountId, Name, Primes>(
    commitment: &GradientCommitmentData<AccountId>,
    task: &TrainingTaskData<Name, Primes>,
    context: &VerificationContext,
) -> Result<VerificationOutcome, VerificationError>
where
    AccountId: Encode,
{
    verify_commitment_fields(commitment, task, context)?;
    let worker_record = context
        .worker_record
        .as_ref()
        .ok_or(VerificationError::WorkerNotRegistered)?;
    // The pre-spec-39 worker norm fields remain decodable compatibility
    // telemetry only. A future operator override must use a dedicated,
    // explicitly named control instead of repurposing those fields.

    // VRF proof verification: ensure the worker cannot forge the audit score.
    let vrf_public_key = worker_record
        .vrf_public_key
        .ok_or(VerificationError::VrfKeyMissing)?;
    if !verify_vrf_proof(
        &commitment.vrf_output,
        &vrf_public_key,
        context.task_id,
        commitment.epoch,
        commitment.shard_index,
        &context.block_hash,
    ) {
        return Err(VerificationError::VrfProofInvalid);
    }

    // Probabilistic audit selection is resolved later from this verified VRF
    // pre-output plus a post-submission block hash; that decision is not exposed
    // at submit time. No worker-supplied norm or legacy norm statistic may
    // override that delayed decision.
    Ok(VerificationOutcome {
        should_audit: false,
        audit_score: Perbill::from_parts(0),
    })
}

/// Structural validation of the P2a PoTT binding.
///
/// What the chain can check here is deliberately narrow: both roots are
/// opaque hashes, so this is not "the transcript is correct" — it is "the
/// transcript is *usable by an auditor*". The soundness of PoTT comes from
/// the audit re-execution (P2b); these checks only remove the ways a worker
/// could submit a binding that no audit can ever act on.
///
/// The load-bearing one is `num_leaves == num_steps`. The audit derives step
/// indices modulo the leaf count, so a worker claiming `num_steps = 500` (and
/// being paid and difficulty-scored for it) while recording 5 leaves would
/// only ever be probed over those 5 — the audited fraction `m/k` would be
/// silently 100% of a trajectory 1% as long as the one it was paid for.
fn validate_transcript_meta<AccountId>(
    commitment: &GradientCommitmentData<AccountId>,
    context: &VerificationContext,
) -> Result<(), VerificationError> {
    let Some(meta) = commitment.transcript_meta.as_ref() else {
        return if context.require_transcript {
            Err(VerificationError::TranscriptMetaMissing)
        } else {
            Ok(())
        };
    };
    if meta.training_commitment.iter().all(|byte| *byte == 0)
        || meta.transcript_root.iter().all(|byte| *byte == 0)
    {
        return Err(VerificationError::TranscriptMetaInvalid);
    }
    if meta.num_leaves != commitment.num_steps {
        return Err(VerificationError::TranscriptMetaInvalid);
    }
    // `scale_log2` bounds the audit tolerance from below (a perturbation
    // under 2^-s is invisible to a state hash), so a worker must not be able
    // to pick a degenerate grid. 8..=40 spans the usable fixed-point range
    // for f32/f64 parameters; `DEFAULT_SCALE_LOG2` is 16.
    if !(8..=40).contains(&meta.scale_log2) {
        return Err(VerificationError::TranscriptMetaInvalid);
    }
    // ADR 0059: `num_samples` is the reward-side contribution weight, and its
    // only other bounds (`MaxSamplesPerRound`, the dataset commitment's
    // `n_records`) never tied it to actual training volume — the audit
    // re-executes selected steps but does not recount samples. With the
    // binding present, `num_leaves` provably equals `num_steps`, and the
    // audit's own reveal budget implies the per-step batch ceiling: a round
    // whose per-step batch exceeds `MaxBatchSizePerStep` could never build a
    // reveal, so any larger claim is indefensible by construction. Commitments
    // without the binding skip this check (non-RequireTranscript chains keep
    // their legacy acceptance rule; RequireTranscript already returned above).
    let step_sample_budget = meta
        .num_leaves
        .checked_mul(context.max_batch_size_per_step)
        // Overflow is unreachable with runtime constants (`num_leaves <=
        // MaxTrainSteps`, `MaxBatchSizePerStep` = 256), but a budget that
        // cannot be computed must fail closed rather than admit everything.
        .ok_or(VerificationError::NumSamplesExceedsStepBudget)?;
    if commitment.num_samples > step_sample_budget {
        return Err(VerificationError::NumSamplesExceedsStepBudget);
    }
    Ok(())
}

fn validate_commitment_profile<AccountId, Name, Primes>(
    commitment: &GradientCommitmentData<AccountId>,
    task: &TrainingTaskData<Name, Primes>,
    max_vector_len: u32,
    require_payload_root: bool,
) -> Result<(), VerificationError> {
    if commitment.verification_profile != task.verification_profile {
        return Err(VerificationError::VerificationProfileMismatch);
    }

    // FL-005: production must bind the chain commitment to the exact ordered
    // set of masked transport chunks. Keep the existing optional fields and
    // SCALE layout so historical commitments remain decodable, but reject
    // their legacy absence whenever the genesis policy is enabled. Performing
    // this check in the pure verifier (rather than only in the extrinsic)
    // keeps every Rust verification entry point on the same fail-closed rule.
    if require_payload_root {
        let payload_root = commitment
            .vector_meta
            .as_ref()
            .and_then(|meta| meta.payload_root.as_ref())
            .ok_or(VerificationError::VectorMetaInvalid)?;
        if payload_root.iter().all(|byte| *byte == 0) {
            return Err(VerificationError::VectorMetaInvalid);
        }
    }

    match task.verification_profile {
        VerificationProfile::V1Norm => {
            // V1 commitments must not carry V2.1 vector metadata.
            if commitment.vector_meta.is_some() {
                return Err(VerificationError::VectorMetaInvalid);
            }
            Ok(())
        }
        VerificationProfile::V2Sketch => {
            let sketch_config = task
                .sketch_config
                .ok_or(VerificationError::SketchMetadataMissing)?;
            if commitment.update_root.iter().all(|byte| *byte == 0)
                || commitment.masked_payload_hash.iter().all(|byte| *byte == 0)
            {
                return Err(VerificationError::SketchMetadataInvalid);
            }
            if commitment.params_id != sketch_config.params_id {
                return Err(VerificationError::ParamsIdMismatch);
            }
            // V2.1 vector metadata (optional: None = legacy V2.0). New
            // fields, never reinterpreted old ones.
            //
            // Cross-module HIGH-1: `vector_len` is self-reported and the
            // aggregation pallet opens `min(sketch_dim, vector_len)`
            // coordinates against it. A vector SHORTER than the task's
            // `sketch_dim` means the committed update covers fewer coordinates
            // than the task's sketch samples — the worker would only ever be
            // probed over the tiny vector it actually committed — so it is
            // rejected. `max_vector_len` (Config::MaxVectorLen) is a sanity
            // ceiling so an absurd length is not accepted untouched.
            if let Some(meta) = commitment.vector_meta.as_ref() {
                if meta.vector_len == 0
                    || meta.chunk_count == 0
                    || meta.chunk_count > meta.vector_len
                    || meta.vector_len < sketch_config.sketch_dim
                    || meta.vector_len > max_vector_len
                    || meta.quantization_version != crate::types::V21_QUANTIZATION_VERSION
                {
                    return Err(VerificationError::VectorMetaInvalid);
                }
                if let Some(payload_root) = meta.payload_root.as_ref()
                    && payload_root.iter().all(|byte| *byte == 0)
                {
                    return Err(VerificationError::VectorMetaInvalid);
                }
            }
            Ok(())
        }
    }
}
