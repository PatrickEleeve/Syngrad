use num_bigint::BigUint;
use num_traits::ToPrimitive;
use serde::{Deserialize, Serialize};

use crate::commitment::{
    IntegerCommitment, PublicParams, is_valid_group_element, remove_claimed_value,
};
use crate::nizk::sigma::{ProofContext, challenge_from_biguints_with_context};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModProof {
    pub claimed_value: BigUint,
    pub shard_prime: u64,
    pub shard_residue: u64,
    pub commitment_t: BigUint,
    pub response_zk: BigUint,
    pub response_zr: BigUint,
}

#[allow(clippy::too_many_arguments)]
pub fn generate_mod_proof(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    witness_value: &BigUint,
    public_claimed_value: &BigUint,
    randomness: &BigUint,
    shard_prime: u64,
    blinding_k: &BigUint,
    blinding_r: &BigUint,
) -> Option<ModProof> {
    generate_mod_proof_with_context(
        params,
        commitment,
        witness_value,
        public_claimed_value,
        randomness,
        shard_prime,
        blinding_k,
        blinding_r,
        &ProofContext::empty(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_mod_proof_with_context(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    witness_value: &BigUint,
    public_claimed_value: &BigUint,
    randomness: &BigUint,
    shard_prime: u64,
    blinding_k: &BigUint,
    blinding_r: &BigUint,
    context: &ProofContext,
) -> Option<ModProof> {
    validate_mod_proof_inputs(params, commitment, public_claimed_value, shard_prime, 0).ok()?;
    let residue = residue_for_prime(witness_value, shard_prime)?;
    let prime = BigUint::from(shard_prime);
    let quotient = (witness_value - BigUint::from(residue)) / &prime;
    let g_tilde = params.generator_g.modpow(&prime, &params.rsa_modulus);
    let commitment_t = (g_tilde.modpow(blinding_k, &params.rsa_modulus)
        * params.generator_h.modpow(blinding_r, &params.rsa_modulus))
        % &params.rsa_modulus;
    let challenge = mod_challenge(
        params,
        commitment,
        public_claimed_value,
        shard_prime,
        residue,
        &commitment_t,
        context,
    );

    Some(ModProof {
        claimed_value: public_claimed_value.clone(),
        shard_prime,
        shard_residue: residue,
        commitment_t,
        response_zk: blinding_k + (&challenge * quotient),
        response_zr: blinding_r + (&challenge * randomness),
    })
}

pub fn verify_mod_proof(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    proof: &ModProof,
) -> bool {
    verify_mod_proof_with_context(params, commitment, proof, &ProofContext::empty())
}

pub fn verify_mod_proof_with_context(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    proof: &ModProof,
    context: &ProofContext,
) -> bool {
    if validate_mod_proof_inputs(
        params,
        commitment,
        &proof.claimed_value,
        proof.shard_prime,
        proof.shard_residue,
    )
    .is_err()
        || !is_valid_group_element(&proof.commitment_t, &params.rsa_modulus)
    {
        return false;
    }

    let adjusted =
        match remove_claimed_value(params, commitment, &BigUint::from(proof.shard_residue)) {
            Some(value) => value,
            None => return false,
        };
    let shard_prime = BigUint::from(proof.shard_prime);
    let g_tilde = params.generator_g.modpow(&shard_prime, &params.rsa_modulus);
    let challenge = mod_challenge(
        params,
        commitment,
        &proof.claimed_value,
        proof.shard_prime,
        proof.shard_residue,
        &proof.commitment_t,
        context,
    );

    let lhs = (g_tilde.modpow(&proof.response_zk, &params.rsa_modulus)
        * params
            .generator_h
            .modpow(&proof.response_zr, &params.rsa_modulus))
        % &params.rsa_modulus;
    let rhs = (&proof.commitment_t * adjusted.modpow(&challenge, &params.rsa_modulus))
        % &params.rsa_modulus;
    lhs == rhs
}

fn residue_for_prime(value: &BigUint, prime: u64) -> Option<u64> {
    if prime < 2 {
        return None;
    }
    (value % BigUint::from(prime)).to_u64()
}

fn validate_mod_proof_inputs(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    claimed_value: &BigUint,
    shard_prime: u64,
    shard_residue: u64,
) -> Result<(), ()> {
    params.validate_structure().map_err(|_| ())?;
    if claimed_value >= &BigUint::from(params.lift_prime)
        || !is_valid_group_element(&commitment.value, &params.rsa_modulus)
        || shard_prime < 2
        || shard_residue >= shard_prime
        || (shard_prime != params.lift_prime && !params.crt_primes.contains(&shard_prime))
    {
        return Err(());
    }
    Ok(())
}

fn mod_challenge(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    claimed_value: &BigUint,
    shard_prime: u64,
    shard_residue: u64,
    commitment_t: &BigUint,
    context: &ProofContext,
) -> BigUint {
    challenge_from_biguints_with_context(
        b"flchain-mod-v1",
        context,
        &[
            &params.rsa_modulus,
            &params.generator_g,
            &params.generator_h,
            &commitment.value,
            claimed_value,
            commitment_t,
        ],
        &[&shard_prime.to_be_bytes(), &shard_residue.to_be_bytes()],
    )
}
