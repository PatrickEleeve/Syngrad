use num_bigint::BigUint;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::{
    IntegerCommitment, ModProof, ProofContext, PublicParams, RangeProof, ShardShare,
    commit_integer, derive_shares, generate_mod_proof_with_context,
    generate_range_proof_with_context,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VssBundle {
    pub secret: BigUint,
    pub lifted_secret: BigUint,
    pub lift_factor: BigUint,
    pub randomness: BigUint,
    pub commitment: IntegerCommitment,
    pub range_proof: RangeProof,
    pub public_mod_proof: ModProof,
    pub mod_proofs: Vec<ModProof>,
    pub shares: Vec<ShardShare>,
}

/// Generate a VSS bundle for the given secret.
///
/// The `_seed` parameter is accepted for API compatibility but **ignored**.
/// All cryptographic randomness is drawn from the OS CSPRNG (`OsRng`).
pub fn prove_secret(params: &PublicParams, secret: impl Into<BigUint>, _seed: u64) -> VssBundle {
    prove_secret_with_context(params, secret, _seed, &ProofContext::empty())
}

/// Generate a VSS bundle whose Fiat-Shamir challenges are bound to a public
/// task/worker/epoch context.
pub fn prove_secret_with_context(
    params: &PublicParams,
    secret: impl Into<BigUint>,
    _seed: u64,
    context: &ProofContext,
) -> VssBundle {
    let secret = secret.into();
    assert!(
        secret < BigUint::from(params.lift_prime),
        "secret must lie in Z_p0 for the lifted VSS construction",
    );
    let mut rng = StdRng::from_os_rng();
    let lift_prime = BigUint::from(params.lift_prime);
    let lifted_secret;
    let lift_factor;

    loop {
        let candidate_u = if params.randomness_bound_l <= 1 {
            BigUint::from(0u8)
        } else {
            BigUint::from(rng.random_range(0..params.randomness_bound_l))
        };
        let candidate_s = &secret + (&candidate_u * &lift_prime);
        if candidate_s < params.p_min {
            lift_factor = candidate_u;
            lifted_secret = candidate_s;
            break;
        }
    }

    let randomness = sample_commitment_randomness(params, &mut rng);
    let range_blinding = sample_commitment_randomness(params, &mut rng);

    let commitment = commit_integer(params, &lifted_secret, &randomness);
    let range_proof = generate_range_proof_with_context(
        params,
        &commitment,
        &lifted_secret,
        &secret,
        &randomness,
        &range_blinding,
        context,
    );
    let shares = derive_shares(&lifted_secret, &params.crt_primes);
    let public_mod_proof = {
        // Response-blinding must dominate `challenge * randomness`
        // (~256 + rsa_bits + 128 bits) with a 128-bit margin, else response_zr
        // leaks the commitment randomness (Theorem 3 ZK). Sample wider than the
        // commitment randomness itself.
        let blinding_k = sample_response_blinding(params, &mut rng);
        let blinding_r = sample_response_blinding(params, &mut rng);
        generate_mod_proof_with_context(
            params,
            &commitment,
            &lifted_secret,
            &secret,
            &randomness,
            params.lift_prime,
            &blinding_k,
            &blinding_r,
            context,
        )
        .expect("valid public mod proof")
    };
    let mod_proofs = params
        .crt_primes
        .iter()
        .map(|prime| {
            let blinding_k = sample_response_blinding(params, &mut rng);
            let blinding_r = sample_response_blinding(params, &mut rng);
            generate_mod_proof_with_context(
                params,
                &commitment,
                &lifted_secret,
                &secret,
                &randomness,
                *prime,
                &blinding_k,
                &blinding_r,
                context,
            )
            .expect("valid mod proof")
        })
        .collect();

    VssBundle {
        secret,
        lifted_secret,
        lift_factor,
        randomness,
        commitment,
        range_proof,
        public_mod_proof,
        mod_proofs,
        shares,
    }
}

fn sample_commitment_randomness(params: &PublicParams, rng: &mut StdRng) -> BigUint {
    sample_randomness_bits(params.rsa_modulus.bits() + 128, rng)
}

/// Sample a first-move (response) blinding wide enough to statistically hide
/// `challenge * randomness`, where `challenge` is 256 bits and `randomness` is
/// `rsa_bits + 128` bits: width = `rsa_bits + 128 + 256 + 128` = `rsa_bits + 512`.
fn sample_response_blinding(params: &PublicParams, rng: &mut StdRng) -> BigUint {
    sample_randomness_bits(params.rsa_modulus.bits() + 512, rng)
}

fn sample_randomness_bits(bit_len: u64, rng: &mut StdRng) -> BigUint {
    let byte_len = bit_len.div_ceil(8) as usize;
    let mut bytes = vec![0u8; byte_len.max(1)];
    rng.fill_bytes(&mut bytes);
    if let Some(first) = bytes.first_mut() {
        let excess_bits = (8 - (bit_len % 8)) % 8;
        if excess_bits > 0 {
            *first &= 0xFFu8 >> excess_bits;
        }
    }
    let candidate = BigUint::from_bytes_be(&bytes);
    if candidate == BigUint::from(0u8) {
        BigUint::from(rng.random_range(1..=u8::MAX))
    } else {
        candidate
    }
}
