use num_bigint::BigUint;
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};

use crate::{
    IntegerCommitment, ModProof, PublicParams, RangeProof, ShardShare, commit_integer,
    derive_shares, generate_mod_proof, generate_range_proof,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VssBundle {
    pub secret: BigUint,
    pub randomness: BigUint,
    pub commitment: IntegerCommitment,
    pub range_proof: RangeProof,
    pub mod_proofs: Vec<ModProof>,
    pub shares: Vec<ShardShare>,
}

pub fn prove_secret(params: &PublicParams, secret: impl Into<BigUint>, seed: u64) -> VssBundle {
    let secret = secret.into();
    let mut rng = StdRng::seed_from_u64(seed);
    let randomness = BigUint::from(rng.random_range(2..params.randomness_bound_l));
    let range_blinding = BigUint::from(rng.random_range(2..params.randomness_bound_l));

    let commitment = commit_integer(params, &secret, &randomness);
    let range_proof =
        generate_range_proof(params, &commitment, &secret, &randomness, &range_blinding);
    let shares = derive_shares(&secret, &params.crt_primes);
    let mod_proofs = params
        .crt_primes
        .iter()
        .map(|prime| {
            let blinding_k = BigUint::from(rng.random_range(2..params.randomness_bound_l));
            let blinding_r = BigUint::from(rng.random_range(2..params.randomness_bound_l));
            generate_mod_proof(
                params,
                &commitment,
                &secret,
                &randomness,
                *prime,
                &blinding_k,
                &blinding_r,
            )
            .expect("valid mod proof")
        })
        .collect();

    VssBundle {
        secret,
        randomness,
        commitment,
        range_proof,
        mod_proofs,
        shares,
    }
}
