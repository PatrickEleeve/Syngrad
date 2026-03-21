use num_bigint::BigUint;
use num_traits::ToPrimitive;
use serde::{Deserialize, Serialize};

use crate::commitment::{IntegerCommitment, PublicParams, remove_claimed_value};
use crate::nizk::sigma::challenge_from_biguints;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModProof {
    pub claimed_value: BigUint,
    pub shard_prime: u64,
    pub shard_residue: u64,
    pub commitment_t: BigUint,
    pub response_zk: BigUint,
    pub response_zr: BigUint,
}

pub fn generate_mod_proof(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    claimed_value: &BigUint,
    randomness: &BigUint,
    shard_prime: u64,
    blinding_k: &BigUint,
    blinding_r: &BigUint,
) -> Option<ModProof> {
    let residue = residue_for_prime(claimed_value, shard_prime)?;
    let prime = BigUint::from(shard_prime);
    let quotient = (claimed_value - BigUint::from(residue)) / &prime;
    let g_tilde = params.generator_g.modpow(&prime, &params.rsa_modulus);
    let commitment_t = (g_tilde.modpow(blinding_k, &params.rsa_modulus)
        * params.generator_h.modpow(blinding_r, &params.rsa_modulus))
        % &params.rsa_modulus;
    let challenge = mod_challenge(
        params,
        commitment,
        claimed_value,
        shard_prime,
        residue,
        &commitment_t,
    );

    Some(ModProof {
        claimed_value: claimed_value.clone(),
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
    let expected_residue = match residue_for_prime(&proof.claimed_value, proof.shard_prime) {
        Some(value) => value,
        None => return false,
    };
    if expected_residue != proof.shard_residue {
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
    (value % BigUint::from(prime)).to_u64()
}

fn mod_challenge(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    claimed_value: &BigUint,
    shard_prime: u64,
    shard_residue: u64,
    commitment_t: &BigUint,
) -> BigUint {
    challenge_from_biguints(
        b"flchain-mod-v1",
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
