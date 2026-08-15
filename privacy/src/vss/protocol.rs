use num_bigint::BigUint;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    IntegerCommitment, ModProof, ProofContext, PublicParams, RangeProof, ShardShare,
    commit_integer, derive_shares, generate_mod_proof_with_context,
    generate_range_proof_with_context,
};

/// Errors produced by VSS bundle generation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VssError {
    /// The public parameters failed structural validation.
    #[error("public parameters failed structural validation: {0}")]
    InvalidParams(crate::ParamError),
    /// The secret must lie in `Z_{lift_prime}` for the lifted construction.
    #[error("secret must be less than lift_prime ({0} >= {1})")]
    SecretOutOfRange(BigUint, u64),
}

/// A complete VSS bundle: integer commitment, NIZK proofs, and CRT shares.
///
/// # SECURITY WARNING — this type carries SECRET witness material (HIGH)
///
/// `secret`, `lifted_secret`, `lift_factor`, and `randomness` are the private
/// witness behind the commitment and proofs. The struct is
/// `Serialize`/`Deserialize` and `Clone`, so it is tempting to ship or persist
/// as-is — DO NOT. Never transmit a bundle to a verifier, aggregator, or
/// blockchain node; never log it, store it on disk, or put it in a public
/// store. Publishing these fields breaks the zero-knowledge property and lets
/// anyone recover the committed gradient.
///
/// Publish ONLY the public verification material: `commitment`, `range_proof`,
/// `public_mod_proof`, `mod_proofs`, and `shares`. The witness fields exist so
/// the prover can keep a single self-contained object locally;
/// [`verify_bundle`](crate::verify_bundle) treats `secret` only as the claimed
/// value bound into the Fiat-Shamir challenges and never requires the witness
/// to be revealed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VssBundle {
    /// SECRET — original un-lifted secret `s` (never publish).
    pub secret: BigUint,
    /// SECRET — lifted secret `S = s + u * p_0` (never publish).
    pub lifted_secret: BigUint,
    /// SECRET — lift factor `u` (never publish).
    pub lift_factor: BigUint,
    /// SECRET — commitment blinding `r` (never publish).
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
///
/// Returns an error (rather than panicking) when the secret is outside
/// `Z_{lift_prime}` or the public parameters are structurally invalid.
pub fn prove_secret(
    params: &PublicParams,
    secret: impl Into<BigUint>,
    _seed: u64,
) -> Result<VssBundle, VssError> {
    prove_secret_with_context(params, secret, _seed, &ProofContext::empty())
}

/// Generate a VSS bundle whose Fiat-Shamir challenges are bound to a public
/// task/worker/epoch context.
///
/// Returns an error (rather than panicking) when the secret is outside
/// `Z_{lift_prime}` or the public parameters are structurally invalid.
pub fn prove_secret_with_context(
    params: &PublicParams,
    secret: impl Into<BigUint>,
    _seed: u64,
    context: &ProofContext,
) -> Result<VssBundle, VssError> {
    let secret = secret.into();
    // Fail CLOSED on malformed parameters: an inconsistent parameter set (e.g.
    // an L that can overflow P_min) would otherwise make the rejection sampling
    // below spin forever or commit to a value the range proof cannot cover.
    params
        .validate_structure()
        .map_err(VssError::InvalidParams)?;
    if secret >= BigUint::from(params.lift_prime) {
        return Err(VssError::SecretOutOfRange(
            secret.clone(),
            params.lift_prime,
        ));
    }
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

    Ok(VssBundle {
        secret,
        lifted_secret,
        lift_factor,
        randomness,
        commitment,
        range_proof,
        public_mod_proof,
        mod_proofs,
        shares,
    })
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
