use codec::Encode;
use flchain_privacy::{
    AuxiliaryCommitment, IntegerCommitment, ModProof, PublicParams, RangeProof, SquareProof,
};
use flchain_task_registry::{TrainingTaskData, VerificationProfile};
use num_bigint::BigUint;
use sp_runtime::Perbill;
use sp_std::vec::Vec;
use thiserror::Error;

use crate::{
    GradientCommitmentData, PublicParamsPayloadData, VerificationContext, VerificationOutcome,
    verify_vrf_proof,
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
    /// Retained for stable pallet metadata. Spec 40 no longer verifies the
    /// VSS NIZKs on chain (ADR 0047), so this is never returned.
    #[error("range proof failed")]
    RangeProofInvalid,
    #[error("mod proof value does not match commitment metadata")]
    ModProofMismatch,
    /// Retained for stable pallet metadata; never returned since spec 40.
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
    /// Legacy error retained for stable pallet metadata. Spec 39 does not
    /// reject a commitment based on worker-selected norm telemetry.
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
    // Decoded only to reject malformed encodings; spec 40 does not verify
    // the NIZKs against it on chain (ADR 0047).
    let _privacy_commitment = IntegerCommitment {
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
    // Spec 40 (ADR 0047): the VSS range/mod NIZKs are NOT verified on chain.
    // At the production 2048-bit width one submission's verification costs
    // ~1.25 s of wasm32 execution, more than the whole normal-class block
    // budget, and since spec 39 the scalar they bind is untrusted telemetry
    // that no admission, audit, reward or slashing decision reads. The proof
    // bytes keep their SCALE layout and are still decoded (malformed
    // encodings are rejected above), and the cheap claim-consistency checks
    // below keep the payload self-consistent. Anyone may verify the proofs
    // off chain; nothing on chain depends on the result.

    let expected_secret_residue = commitment.gradient_norm_quantized as u64;
    if public_mod_proof.claimed_value != expected_value
        || public_mod_proof.shard_prime != params.lift_prime
        || public_mod_proof.shard_residue != expected_secret_residue
    {
        return Err(VerificationError::ModProofMismatch);
    }

    if mod_proof.claimed_value != expected_value || mod_proof.shard_prime != shard_prime {
        return Err(VerificationError::ModProofMismatch);
    }

    let worker_record = context
        .worker_record
        .as_ref()
        .ok_or(VerificationError::WorkerNotRegistered)?;
    // `gradient_norm_quantized` proves only that a worker-selected scalar is
    // bounded and commitment-consistent. It does NOT prove that the scalar was
    // produced by the declared training run, so it must never reject work or
    // influence admission, audit selection, rewards, reputation or slashing.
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
