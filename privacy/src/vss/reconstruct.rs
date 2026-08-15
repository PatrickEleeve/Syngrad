use num_bigint::{BigInt, BigUint, ToBigInt};
use num_traits::{One, Zero};
use thiserror::Error;

use crate::commitment::mod_inverse;
use crate::{PublicParams, ShardShare};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReconstructionError {
    #[error("at least one share is required")]
    EmptyShares,
    #[error("insufficient shares: got {provided}, need at least {required}")]
    InsufficientShares { provided: usize, required: usize },
    #[error("share residue must be less than its prime")]
    InvalidShare,
    #[error("share primes must be pairwise coprime")]
    NonInvertibleModulus,
    #[error("share prime {0} is not a configured CRT prime")]
    UnknownSharePrime(u64),
    #[error("share primes must be distinct, got duplicate {0}")]
    DuplicateSharePrime(u64),
}

pub fn reconstruct_master_secret(shares: &[ShardShare]) -> Result<BigUint, ReconstructionError> {
    if shares.is_empty() {
        return Err(ReconstructionError::EmptyShares);
    }
    if shares
        .iter()
        .any(|share| share.prime < 2 || share.residue >= share.prime)
    {
        return Err(ReconstructionError::InvalidShare);
    }

    let modulus = shares.iter().fold(BigUint::one(), |acc, share| {
        acc * BigUint::from(share.prime)
    });
    let modulus_big = modulus.to_bigint().expect("BigUint to BigInt");
    let mut acc = BigInt::zero();

    for share in shares {
        let prime = BigUint::from(share.prime);
        let partial = &modulus / &prime;
        let inverse = mod_inverse(&(partial.clone() % &prime), &prime)
            .ok_or(ReconstructionError::NonInvertibleModulus)?;
        acc += BigInt::from(share.residue)
            * partial.to_bigint().expect("BigUint to BigInt")
            * inverse.to_bigint().expect("BigUint to BigInt");
    }

    let mut result = acc % &modulus_big;
    if result < BigInt::zero() {
        result += &modulus_big;
    }
    Ok(result.to_biguint().expect("positive reconstruction"))
}

pub fn reconstruct_secret(
    params: &PublicParams,
    shares: &[ShardShare],
) -> Result<BigUint, ReconstructionError> {
    if shares.len() < params.threshold {
        return Err(ReconstructionError::InsufficientShares {
            provided: shares.len(),
            required: params.threshold,
        });
    }
    // Every share must reference a configured CRT prime, and the prime set must
    // be distinct. A foreign or duplicated prime could otherwise bias or break
    // CRT recovery (and would never be produced by an honest prover).
    let mut seen_primes = Vec::with_capacity(shares.len());
    for share in shares {
        if !params.crt_primes.contains(&share.prime) {
            return Err(ReconstructionError::UnknownSharePrime(share.prime));
        }
        if seen_primes.contains(&share.prime) {
            return Err(ReconstructionError::DuplicateSharePrime(share.prime));
        }
        seen_primes.push(share.prime);
    }
    Ok(reconstruct_master_secret(shares)? % BigUint::from(params.lift_prime))
}
