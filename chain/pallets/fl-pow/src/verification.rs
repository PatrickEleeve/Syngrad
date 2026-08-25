use codec::Encode;
use flchain_privacy::{
    AuxiliaryCommitment, IntegerCommitment, ModProof, ProofContext, PublicParams, RangeProof,
    SquareProof, verify_mod_proof_with_context, verify_range_proof_with_context,
};
use flchain_task_registry::{TrainingTaskData, VerificationProfile};
use num_bigint::BigUint;
use sp_runtime::Perbill;
use sp_std::vec::Vec;
use thiserror::Error;

use crate::{
    GradientCommitmentData, MAX_WORKER_STD_QUANTIZED, PublicParamsPayloadData, VerificationContext,
    VerificationOutcome, verify_vrf_proof,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerificationError {
    #[error("task public parameters are invalid")]
    InvalidPublicParams,
    #[error("commitment payload contains invalid big integer encoding")]
    InvalidBigUintEncoding,
    #[error("model hash does not match task")]
    ModelMismatch,
    #[error("verification profile does not match task")]
    VerificationProfileMismatch,
    #[error("V2 sketch metadata is missing")]
    SketchMetadataMissing,
    #[error("V2 sketch metadata is invalid")]
    SketchMetadataInvalid,
    #[error("public parameter id does not match task sketch config")]
    ParamsIdMismatch,
    #[error("public parameter id is not bound to a ceremony transcript")]
    CeremonyBindingInvalid,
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
    #[error("range proof value does not match commitment metadata")]
    RangeProofMismatch,
    #[error("range proof failed")]
    RangeProofInvalid,
    #[error("mod proof value does not match commitment metadata")]
    ModProofMismatch,
    #[error("mod proof failed")]
    ModProofInvalid,
    #[error("public gradient norm lies outside Z_p0")]
    PublicValueOutOfRange,
    #[error("DP attestation is missing or all-zero")]
    DpAttestationInvalid,
    #[error("declared DP sigma is below the required minimum")]
    DpSigmaTooLow,
    #[error("declared DP sigma exceeds the maximum allowed")]
    DpSigmaTooHigh,
    #[error("self-reported num_samples is zero or exceeds the per-round maximum")]
    InvalidNumSamples,
    #[error("worker record is missing")]
    WorkerNotRegistered,
    #[error("commitment is a statistical anomaly")]
    StatisticalAnomaly,
    #[error("worker has not registered a VRF public key")]
    VrfKeyMissing,
    #[error("VRF proof is invalid")]
    VrfProofInvalid,
}

pub fn verify_commitment<AccountId, Bytes, Name, Primes>(
    commitment: &GradientCommitmentData<AccountId, Bytes>,
    task: &TrainingTaskData<Name, Primes>,
    params_payload: &PublicParamsPayloadData<Bytes>,
    context: &VerificationContext,
) -> Result<VerificationOutcome, VerificationError>
where
    AccountId: Encode,
    Bytes: AsRef<[u8]>,
    Primes: AsRef<[u64]>,
{
    let params = build_public_params(params_payload, task)?;
    let privacy_commitment = IntegerCommitment {
        value: decode_biguint(&commitment.gradient_commitment.value)?,
    };
    let range_proof = RangeProof {
        claimed_value: BigUint::from(commitment.range_proof.claimed_value),
        lower: commitment
            .range_proof
            .lower
            .iter()
            .map(|a| decode_auxiliary_commitment(a))
            .collect::<Result<Vec<_>, _>>()?,
        upper: commitment
            .range_proof
            .upper
            .iter()
            .map(|a| decode_auxiliary_commitment(a))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mod_proof = ModProof {
        claimed_value: BigUint::from(commitment.mod_proof.claimed_value),
        shard_prime: commitment.mod_proof.shard_prime,
        shard_residue: commitment.mod_proof.shard_residue,
        commitment_t: decode_biguint(&commitment.mod_proof.commitment_t)?,
        response_zk: decode_biguint(&commitment.mod_proof.response_zk)?,
        response_zr: decode_biguint(&commitment.mod_proof.response_zr)?,
    };
    let public_mod_proof = ModProof {
        claimed_value: BigUint::from(commitment.public_mod_proof.claimed_value),
        shard_prime: commitment.public_mod_proof.shard_prime,
        shard_residue: commitment.public_mod_proof.shard_residue,
        commitment_t: decode_biguint(&commitment.public_mod_proof.commitment_t)?,
        response_zk: decode_biguint(&commitment.public_mod_proof.response_zk)?,
        response_zr: decode_biguint(&commitment.public_mod_proof.response_zr)?,
    };

    if commitment.model_hash != task.model_hash {
        return Err(VerificationError::ModelMismatch);
    }
    validate_commitment_profile(
        commitment,
        task,
        params_payload,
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
    if commitment.num_steps > context.max_train_steps.max(task.min_train_steps) {
        return Err(VerificationError::ExcessiveSteps);
    }
    // MED-6: `num_samples` is self-reported and passed straight to the rewards
    // observer as the contribution weight, so it must be a positive, bounded
    // count. Zero would pay a worker for work on no data; an unbounded value
    // would let a worker inflate its contribution arbitrarily.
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
    // Sigma interval gate (HIGH-3): the DP layer is only meaningful if the
    // worker actually injected noise, so `dp_sigma_quantized` must be within
    // [min, max]. `dp_sigma_quantized` is a committed field bound into the
    // `dp_noise_commitment` preimage, so a worker cannot claim a high sigma
    // here while having used a lower one without that mismatch surfacing
    // during audit re-execution — but it CAN claim an absurdly high sigma to
    // make the on-chain per-round epsilon estimate collapse to ~0. The upper
    // bound closes that billing loophole.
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

    let shard_prime = *task
        .crt_primes
        .as_ref()
        .get(commitment.shard_index as usize)
        .ok_or(VerificationError::UnknownShard)?;
    let expected_value = BigUint::from(commitment.gradient_norm_quantized);
    if expected_value >= BigUint::from(params.lift_prime) {
        return Err(VerificationError::PublicValueOutOfRange);
    }
    if range_proof.claimed_value != expected_value {
        return Err(VerificationError::RangeProofMismatch);
    }
    let proof_context = ProofContext::new(
        context.task_id,
        commitment.epoch,
        commitment.shard_index,
        commitment.worker.encode(),
        task.model_hash,
    );
    if !verify_range_proof_with_context(&params, &privacy_commitment, &range_proof, &proof_context)
    {
        return Err(VerificationError::RangeProofInvalid);
    }

    let expected_secret_residue = commitment.gradient_norm_quantized as u64;
    if public_mod_proof.claimed_value != expected_value
        || public_mod_proof.shard_prime != params.lift_prime
        || public_mod_proof.shard_residue != expected_secret_residue
    {
        return Err(VerificationError::ModProofMismatch);
    }
    if !verify_mod_proof_with_context(
        &params,
        &privacy_commitment,
        &public_mod_proof,
        &proof_context,
    ) {
        return Err(VerificationError::ModProofInvalid);
    }

    if mod_proof.claimed_value != expected_value || mod_proof.shard_prime != shard_prime {
        return Err(VerificationError::ModProofMismatch);
    }
    if !verify_mod_proof_with_context(&params, &privacy_commitment, &mod_proof, &proof_context) {
        return Err(VerificationError::ModProofInvalid);
    }

    let worker_record = context
        .worker_record
        .as_ref()
        .ok_or(VerificationError::WorkerNotRegistered)?;
    // A worker whose record still carries the placeholder/sentinel std (or an
    // implausibly large one) has no calibrated baseline yet. A deviation test
    // against that sentinel is effectively a no-op — it would admit nearly any
    // value — so fall back to the absolute semantic bound and force these
    // pre-baseline submissions into the audit set rather than trusting them.
    //
    // LOW-10: the bound is `MAX_WORKER_STD_QUANTIZED`, not the sentinel itself.
    // A std just below the sentinel would still be "a baseline" under a
    // sentinel test while making `allowed_deviation = multiplier * std` admit
    // any plausible norm; `update_worker_record` also rejects such records.
    let has_baseline = worker_record.std_norm_quantized < MAX_WORKER_STD_QUANTIZED;
    let mut force_audit = false;
    if has_baseline {
        // Saturating: both operands are governance-/record-controlled u128s, so
        // a large multiplier must not overflow (debug panic / release wrap).
        let allowed_deviation = context
            .max_norm_deviation_multiplier
            .saturating_mul(worker_record.std_norm_quantized.max(1));
        let deviation = commitment
            .gradient_norm_quantized
            .abs_diff(worker_record.avg_norm_quantized);
        if deviation > allowed_deviation {
            return Err(VerificationError::StatisticalAnomaly);
        }
    } else {
        // Absolute bound: the norm must lie within the proven reconstruction
        // range. (Defense in depth — also enforced above via `lift_prime`.)
        if commitment.gradient_norm_quantized >= u128::from(params.lift_prime) {
            return Err(VerificationError::StatisticalAnomaly);
        }
        force_audit = true;
    }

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
    // at submit time. `should_audit` here is the *deterministic* policy override
    // that forces an audit when the worker has no calibrated baseline yet.
    Ok(VerificationOutcome {
        should_audit: force_audit,
        audit_score: Perbill::from_parts(0),
    })
}

/// Domain-separation prefix for the ceremony-bound `params_id` (M7).
pub const PARAMS_BINDING_DOMAIN: &[u8] = b"FLCHAIN-PARAMS-V1";

/// Ceremony-bound public-parameter identifier (M7).
///
/// Byte-level spec (documented in docs/CRYPTO_SETUP.md; Python twin:
/// `flchain_fl.ceremony.ceremony_params_id`):
///
/// ```text
/// params_id = blake2b-256(
///     "FLCHAIN-PARAMS-V1"          // 17 raw bytes, no length prefix
///     ‖ transcript_hash            // 32 bytes (blake2b-256 of the
///                                  //  canonical ceremony transcript JSON)
///     ‖ len(N)          (u32, 4B big-endian) ‖ N (canonical big-endian)
///     ‖ len(g)          (u32, 4B big-endian) ‖ g (canonical big-endian)
///     ‖ len(h)          (u32, 4B big-endian) ‖ h (canonical big-endian)
///     ‖ num_crt_primes  (u32, 4B big-endian)
///     ‖ each p_i        (u64, 8B big-endian, task order)
///     ‖ lift_prime      (u64, 8B big-endian)
///     ‖ threshold       (u16, 2B big-endian)
///     ‖ randomness_bound_l (u64, 8B big-endian)
/// )
/// ```
// Each argument is a distinct field of the ceremony preimage the chain binds;
// grouping them into a struct would only add an indirection here.
#[allow(clippy::too_many_arguments)]
pub fn ceremony_params_id(
    transcript_hash: &[u8; 32],
    rsa_modulus: &[u8],
    generator_g: &[u8],
    generator_h: &[u8],
    crt_primes: &[u64],
    lift_prime: u64,
    threshold: u16,
    randomness_bound_l: u64,
) -> [u8; 32] {
    fn append_bytes(preimage: &mut Vec<u8>, value: &[u8]) {
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        preimage.extend_from_slice(&len.to_be_bytes());
        preimage.extend_from_slice(value);
    }

    let mut preimage = Vec::with_capacity(
        PARAMS_BINDING_DOMAIN.len()
            + 32
            + 12
            + rsa_modulus.len()
            + generator_g.len()
            + generator_h.len()
            + 4
            + crt_primes.len() * 8
            + 8
            + 2
            + 8,
    );
    preimage.extend_from_slice(PARAMS_BINDING_DOMAIN);
    preimage.extend_from_slice(transcript_hash);
    append_bytes(&mut preimage, rsa_modulus);
    append_bytes(&mut preimage, generator_g);
    append_bytes(&mut preimage, generator_h);
    preimage.extend_from_slice(&(crt_primes.len() as u32).to_be_bytes());
    for prime in crt_primes {
        preimage.extend_from_slice(&prime.to_be_bytes());
    }
    preimage.extend_from_slice(&lift_prime.to_be_bytes());
    preimage.extend_from_slice(&threshold.to_be_bytes());
    preimage.extend_from_slice(&randomness_bound_l.to_be_bytes());
    sp_io::hashing::blake2_256(&preimage)
}

pub(crate) fn validate_public_params_payload<Bytes, Name, Primes>(
    payload: &PublicParamsPayloadData<Bytes>,
    task: &TrainingTaskData<Name, Primes>,
    allow_insecure_demo: bool,
    transcript_hash: &[u8; 32],
) -> Result<(), VerificationError>
where
    Bytes: AsRef<[u8]>,
    Primes: AsRef<[u64]>,
{
    let params = build_public_params(payload, task)?;
    if task.verification_profile == VerificationProfile::V2Sketch {
        let sketch_config = task
            .sketch_config
            .ok_or(VerificationError::SketchMetadataMissing)?;
        if payload.params_id != sketch_config.params_id || payload.params_id.iter().all(|b| *b == 0)
        {
            return Err(VerificationError::ParamsIdMismatch);
        }
    }
    params
        .validate_with_policy(allow_insecure_demo)
        .map_err(|_| VerificationError::InvalidPublicParams)?;

    // M7 ceremony binding: production chains (AllowDemoParams = false) only
    // accept parameters whose `params_id` is derived from a supplied ceremony
    // transcript hash, so the on-chain group is publicly attributable to a
    // recorded setup ceremony. Demo chains are exempt (existing behavior).
    if !allow_insecure_demo {
        if transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(VerificationError::CeremonyBindingInvalid);
        }
        let expected = ceremony_params_id(
            transcript_hash,
            payload.rsa_modulus.as_ref(),
            payload.generator_g.as_ref(),
            payload.generator_h.as_ref(),
            task.crt_primes.as_ref(),
            payload.lift_prime,
            payload.threshold,
            payload.randomness_bound_l,
        );
        if payload.params_id != expected {
            return Err(VerificationError::CeremonyBindingInvalid);
        }
    }
    Ok(())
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
fn validate_transcript_meta<AccountId, Bytes>(
    commitment: &GradientCommitmentData<AccountId, Bytes>,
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
    Ok(())
}

fn validate_commitment_profile<AccountId, Bytes, Name, Primes>(
    commitment: &GradientCommitmentData<AccountId, Bytes>,
    task: &TrainingTaskData<Name, Primes>,
    params_payload: &PublicParamsPayloadData<Bytes>,
    max_vector_len: u32,
    require_payload_root: bool,
) -> Result<(), VerificationError>
where
    Bytes: AsRef<[u8]>,
{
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
            if commitment.params_id != sketch_config.params_id
                || params_payload.params_id != sketch_config.params_id
            {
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

fn build_public_params<Bytes, Name, Primes>(
    payload: &PublicParamsPayloadData<Bytes>,
    task: &TrainingTaskData<Name, Primes>,
) -> Result<PublicParams, VerificationError>
where
    Bytes: AsRef<[u8]>,
    Primes: AsRef<[u64]>,
{
    let threshold = payload.threshold as usize;
    let crt_primes = task.crt_primes.as_ref().to_vec();
    if threshold == 0 || threshold > crt_primes.len() {
        return Err(VerificationError::InvalidPublicParams);
    }

    let mut smallest = crt_primes.clone();
    smallest.sort_unstable();
    let p_min = smallest
        .iter()
        .take(threshold)
        .fold(BigUint::from(1u8), |acc, prime| acc * BigUint::from(*prime));

    let params = PublicParams {
        rsa_modulus: decode_biguint(&payload.rsa_modulus)?,
        generator_g: decode_biguint(&payload.generator_g)?,
        generator_h: decode_biguint(&payload.generator_h)?,
        lift_prime: payload.lift_prime,
        crt_primes,
        threshold,
        p_min,
        randomness_bound_l: payload.randomness_bound_l,
    };
    params
        .validate_structure()
        .map_err(|_| VerificationError::InvalidPublicParams)?;
    Ok(params)
}

fn decode_biguint<Bytes: AsRef<[u8]>>(bytes: &Bytes) -> Result<BigUint, VerificationError> {
    let raw = bytes.as_ref();
    if raw.is_empty() {
        return Err(VerificationError::InvalidBigUintEncoding);
    }
    Ok(BigUint::from_bytes_be(raw))
}

fn decode_auxiliary_commitment<Bytes: AsRef<[u8]>>(
    payload: &crate::AuxiliaryCommitmentPayloadData<Bytes>,
) -> Result<AuxiliaryCommitment, VerificationError> {
    Ok(AuxiliaryCommitment {
        value: decode_biguint(&payload.value)?,
        invert_blinding: payload.invert_blinding,
        square_proof: SquareProof {
            root_commitment: decode_biguint(&payload.square_proof.root_commitment)?,
            t_root: decode_biguint(&payload.square_proof.t_root)?,
            t_consistency: decode_biguint(&payload.square_proof.t_consistency)?,
            z_w: decode_biguint(&payload.square_proof.z_w)?,
            z_r: decode_biguint(&payload.square_proof.z_r)?,
        },
    })
}

/// S4 — cohort-relative anomaly detection (docs/FLPOW_SECURITY.md).
///
/// The deployed check compares a worker against its OWN history, which a
/// worker that has been consistently fabricating passes trivially: it is
/// consistent with itself. This compares against the peers who trained the
/// same shard of the same task in the same epoch.
///
/// ```text
/// mad_eff = max(MAD, median · mad_floor_bps / 10_000)
/// z       = |norm_i − median| / (1.4826 · mad_eff)
/// ```
///
/// Four properties are load-bearing, each for a reason that only shows up
/// against the real code:
///
/// * **It can only flag for audit, never reject.** `submit_commitment`
///   verifies ONE commitment, and the cohort for `(task, epoch, shard)` only
///   exists once peers have submitted. A rejection rule would be
///   order-dependent: the adversary submits first and escapes entirely,
///   while an early honest outlier moves the baseline for everyone after it.
///   A slash still only ever follows a committee verdict.
/// * **MAD = 0 is the common case.** Honest workers all clip to the same
///   `max_grad_norm`, so norms cluster tightly and MAD is frequently zero —
///   an unfloored z is then infinite for every worker that is not identical,
///   i.e. the whole cohort.
/// * **Below `min_cohort` it is skipped.** Median/MAD are not estimators on
///   2–4 samples, and a tiny cohort is exactly where one honest worker looks
///   anomalous. Single-worker rounds are therefore byte-identical to before.
/// * **A zero median means no scale.** Skip rather than divide.
///
/// `1.4826` (the normal-consistency constant) is applied as `14826/10000` in
/// integer arithmetic; the runtime has no floats.
pub fn cohort_should_audit(
    peer_norms: &[u128],
    own_norm: u128,
    max_z_x100: u32,
    mad_floor_bps: u16,
    min_cohort: u32,
) -> bool {
    if (peer_norms.len() as u32) < min_cohort.max(1) {
        return false;
    }
    let mut sorted: Vec<u128> = peer_norms.to_vec();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    if median == 0 {
        return false;
    }

    let mut deviations: Vec<u128> = sorted
        .iter()
        .map(|norm| norm.abs_diff(median))
        .collect::<Vec<_>>();
    deviations.sort_unstable();
    let mad = deviations[deviations.len() / 2];

    // The floor must not vanish to zero through integer truncation, or a
    // tightly-clustered cohort silently disables the check.
    let floor = median
        .saturating_mul(mad_floor_bps as u128)
        .saturating_div(10_000)
        .max(1);
    let mad_eff = mad.max(floor);

    // z > max_z  <=>  |norm - median| * 10_000 * 100 > max_z_x100 * 14_826 * mad_eff
    let deviation = own_norm.abs_diff(median);
    let Some(lhs) = deviation.checked_mul(1_000_000) else {
        // A deviation this large is unambiguously anomalous; overflow here
        // must not read as "within range".
        return true;
    };
    let rhs = (max_z_x100 as u128)
        .saturating_mul(14_826)
        .saturating_mul(mad_eff);
    lhs > rhs
}

#[cfg(test)]
mod cohort_tests {
    use super::cohort_should_audit;

    const MAX_Z_X100: u32 = 350;
    const FLOOR_BPS: u16 = 100;
    const MIN_COHORT: u32 = 5;

    fn check(peers: &[u128], own: u128) -> bool {
        cohort_should_audit(peers, own, MAX_Z_X100, FLOOR_BPS, MIN_COHORT)
    }

    #[test]
    fn a_typical_member_of_a_normal_cohort_is_not_flagged() {
        let peers = [1_000u128, 1_010, 995, 1_005, 1_002, 998];
        assert!(!check(&peers, 1_003));
    }

    #[test]
    fn a_far_outlier_is_flagged() {
        let peers = [1_000u128, 1_010, 995, 1_005, 1_002, 998];
        assert!(check(&peers, 900_000));
        // ...and symmetric on the low side: a near-zero norm among peers
        // that all did real work is the free-rider signature.
        assert!(check(&peers, 1));
    }

    #[test]
    fn a_tightly_clustered_cohort_does_not_flag_everyone() {
        // MAD = 0 here. Unfloored, z is infinite for anyone not exactly at
        // the median — which is most of an honest cohort.
        let peers = [1_000u128; 8];
        assert!(!check(&peers, 1_000));
        assert!(!check(&peers, 1_001), "one unit off must not be anomalous");
        // The floor still lets a gross outlier through to audit.
        assert!(check(&peers, 500_000));
    }

    #[test]
    fn a_small_cohort_is_skipped_entirely() {
        // Byte-identical to pre-S4 behaviour: a single-worker or tiny round
        // is never flagged by this check, however extreme the value.
        assert!(!check(&[1_000u128, 1_001], 999_999));
        assert!(!check(&[], 999_999));
    }

    #[test]
    fn a_zero_median_cohort_is_skipped() {
        // No scale to normalise against; dividing would be meaningless.
        assert!(!check(&[0u128; 8], 999_999));
    }

    #[test]
    fn an_extreme_deviation_never_reads_as_within_range() {
        // Overflow must resolve toward "audit this", because the opposite
        // direction silently exempts the most extreme submissions there are.
        let peers = [1u128; 8];
        assert!(check(&peers, u128::MAX));
    }
}
