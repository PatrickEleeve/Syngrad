use alloc::vec;
use alloc::vec::Vec;
use num_bigint::{BigInt, BigUint, ToBigInt};
use num_traits::{One, Zero};
use sha2::{Digest, Sha256};

pub fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    let value = value.to_bigint()?;
    let modulus_big = modulus.to_bigint()?;
    let (gcd, x, _) = extended_gcd(value, modulus_big.clone());
    if gcd != BigInt::one() {
        return None;
    }

    let mut normalized = x % &modulus_big;
    if normalized < BigInt::zero() {
        normalized += &modulus_big;
    }
    normalized.to_biguint()
}

pub fn biguint_bytes(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    if bytes.is_empty() { vec![0] } else { bytes }
}

pub fn hash_to_biguint(parts: &[&[u8]]) -> BigUint {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    BigUint::from_bytes_be(&hasher.finalize())
}

fn extended_gcd(a: BigInt, b: BigInt) -> (BigInt, BigInt, BigInt) {
    if b.is_zero() {
        (a, BigInt::one(), BigInt::zero())
    } else {
        let (g, x1, y1) = extended_gcd(b.clone(), a.clone() % b.clone());
        (g, y1.clone(), x1 - (a / b) * y1)
    }
}
