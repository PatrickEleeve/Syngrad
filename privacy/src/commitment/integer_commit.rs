use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

use crate::commitment::{PublicParams, mod_inverse};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegerCommitment {
    pub value: BigUint,
}

pub fn commit_integer(
    params: &PublicParams,
    secret: &BigUint,
    randomness: &BigUint,
) -> IntegerCommitment {
    let g_term = params.generator_g.modpow(secret, &params.rsa_modulus);
    let h_term = params.generator_h.modpow(randomness, &params.rsa_modulus);
    IntegerCommitment {
        value: (g_term * h_term) % &params.rsa_modulus,
    }
}

pub fn verify_opening(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    secret: &BigUint,
    randomness: &BigUint,
) -> bool {
    commit_integer(params, secret, randomness) == *commitment
}

pub(crate) fn remove_claimed_value(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    claimed_value: &BigUint,
) -> Option<BigUint> {
    let g_claim = params
        .generator_g
        .modpow(claimed_value, &params.rsa_modulus);
    let inverse = mod_inverse(&g_claim, &params.rsa_modulus)?;
    Some((&commitment.value * inverse) % &params.rsa_modulus)
}
