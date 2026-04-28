use flchain_privacy::{
    verify_mod_proof, verify_range_proof, AuxiliaryCommitment, IntegerCommitment, ModProof,
    PublicParams, RangeProof, SquareProof,
};
use flchain_task_registry::TrainingTaskData;
use num_bigint::BigUint;
use sp_std::vec::Vec;
use thiserror::Error;

use crate::{
    derive_vrf_output, evaluate, verify_vrf_proof, GradientCommitmentData, PublicParamsPayloadData,
    VerificationContext, VerificationOutcome,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerificationError {
    #[error("task public parameters are invalid")]
    InvalidPublicParams,
    #[error("commitment payload contains invalid big integer encoding")]
    InvalidBigUintEncoding,
    #[error("model hash does not match task")]
    ModelMismatch,
    #[error("worker did not satisfy minimum training steps")]
    InsufficientSteps,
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
    if commitment.num_steps < context.min_train_steps.max(task.min_train_steps) {
        return Err(VerificationError::InsufficientSteps);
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
    if !verify_range_proof(&params, &privacy_commitment, &range_proof) {
        return Err(VerificationError::RangeProofInvalid);
    }

    let expected_secret_residue = commitment.gradient_norm_quantized as u64;
    if public_mod_proof.claimed_value != expected_value
        || public_mod_proof.shard_prime != params.lift_prime
        || public_mod_proof.shard_residue != expected_secret_residue
    {
        return Err(VerificationError::ModProofMismatch);
    }
    if !verify_mod_proof(&params, &privacy_commitment, &public_mod_proof) {
        return Err(VerificationError::ModProofInvalid);
    }

    if mod_proof.claimed_value != expected_value
        || mod_proof.shard_prime != shard_prime
    {
        return Err(VerificationError::ModProofMismatch);
    }
    if !verify_mod_proof(&params, &privacy_commitment, &mod_proof) {
        return Err(VerificationError::ModProofInvalid);
    }

    let worker_record = context
        .worker_record
        .as_ref()
        .ok_or(VerificationError::WorkerNotRegistered)?;
    let allowed_deviation =
        context.max_norm_deviation_multiplier * worker_record.std_norm_quantized.max(1);
    let deviation = commitment
        .gradient_norm_quantized
        .abs_diff(worker_record.avg_norm_quantized);
    if deviation > allowed_deviation {
        return Err(VerificationError::StatisticalAnomaly);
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

    let audit_output = derive_vrf_output(
        &commitment.vrf_output,
        &vrf_public_key,
        context.task_id,
        commitment.epoch,
        commitment.shard_index,
        &context.block_hash,
    )
    .ok_or(VerificationError::VrfProofInvalid)?;

    let audit_score = evaluate(&audit_output);
    Ok(VerificationOutcome {
        should_audit: audit_score <= context.audit_probability,
        audit_score,
    })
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

    Ok(PublicParams {
        rsa_modulus: decode_biguint(&payload.rsa_modulus)?,
        generator_g: decode_biguint(&payload.generator_g)?,
        generator_h: decode_biguint(&payload.generator_h)?,
        lift_prime: payload.lift_prime,
        crt_primes,
        threshold,
        p_min,
        randomness_bound_l: payload.randomness_bound_l,
    })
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
