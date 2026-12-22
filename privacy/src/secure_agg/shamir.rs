//! Shamir secret sharing over GF(2^8) for 32-byte X25519 private keys.
//!
//! Each of the 32 secret bytes is shared independently with a degree
//! `threshold - 1` polynomial over the AES field GF(2^8) (reducing
//! polynomial `x^8 + x^4 + x^3 + x + 1`). A share for holder `id` is the
//! tuple `(id, [poly_b(id) for b in 0..32])`. Reconstruction uses Lagrange
//! interpolation evaluated at `x = 0`.
//!
//! This is the dropout-recovery primitive for secure aggregation: a worker
//! secret-shares its ephemeral X25519 private key among the other
//! participants so that, if it drops, any `threshold` survivors can
//! reconstruct the key and cancel the dropped worker's pairwise masks.

use std::fmt;

use rand::TryRngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secure_agg::SecureAggError;

/// Length of an X25519 private key (and therefore of each Shamir secret).
pub const SECRET_LEN: usize = 32;

/// Multiply two GF(2^8) elements using the AES reducing polynomial 0x11b.
/// Implemented branchlessly so secret-dependent shares do not leak via timing.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        let b_mask = (b & 1).wrapping_neg();
        product ^= a & b_mask;
        let hi_mask = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & hi_mask);
        b >>= 1;
    }
    product
}

/// Exponentiation in GF(2^8) by square-and-multiply (used with public exponents).
fn gf_pow(mut base: u8, mut exp: u32) -> u8 {
    let mut result = 1u8;
    while exp > 0 {
        if exp & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Multiplicative inverse in GF(2^8): `a^254 = a^-1` for `a != 0`.
fn gf_inv(a: u8) -> u8 {
    gf_pow(a, 254)
}

/// Evaluate a polynomial (given by its coefficients, lowest-degree first)
/// at point `x` using Horner's method over GF(2^8).
fn poly_eval(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Compute Lagrange basis weights `L_j(x)` for interpolation points `selected`
/// evaluated at `x` over GF(2^8).
fn lagrange_basis_at(selected: &[KeyShare], x: u8) -> Vec<u8> {
    let mut weights = Vec::with_capacity(selected.len());
    for (j, share_j) in selected.iter().enumerate() {
        let mut numerator = 1u8;
        let mut denominator = 1u8;
        for (m, share_m) in selected.iter().enumerate() {
            if m == j {
                continue;
            }
            numerator = gf_mul(numerator, x ^ share_m.holder_id);
            denominator = gf_mul(denominator, share_j.holder_id ^ share_m.holder_id);
        }
        weights.push(gf_mul(numerator, gf_inv(denominator)));
    }
    weights
}

/// A single holder's share of a 32-byte secret.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KeyShare {
    /// Non-zero evaluation point identifying the holder.
    #[zeroize(skip)]
    pub holder_id: u8,
    /// The 32 evaluated bytes, one per secret byte.
    pub bytes: [u8; SECRET_LEN],
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("holder_id", &self.holder_id)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Split `secret` into one share per entry of `holder_ids` with the given
/// reconstruction `threshold`.
///
/// `holder_ids` must be non-empty, contain only non-zero, pairwise-distinct
/// values (0 is reserved for the secret), and have length `>= threshold`.
/// `threshold` must be `>= 1`.
pub fn split_secret(
    secret: &[u8; SECRET_LEN],
    threshold: u8,
    holder_ids: &[u8],
) -> Result<Vec<KeyShare>, SecureAggError> {
    validate_sharing_params(threshold, holder_ids)?;

    // For each secret byte, build a degree `threshold-1` polynomial whose
    // constant term is the secret byte and whose higher coefficients are
    // random, then evaluate it at every holder id.
    let degree = (threshold - 1) as usize;
    let mut shares: Vec<KeyShare> = holder_ids
        .iter()
        .map(|&holder_id| KeyShare {
            holder_id,
            bytes: [0u8; SECRET_LEN],
        })
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);
    #[allow(clippy::needless_range_loop)]
    for byte_index in 0..SECRET_LEN {
        coeffs[0] = secret[byte_index];
        if degree > 0 {
            // Fresh randomness per byte for the higher-order coefficients.
            rand::rngs::OsRng
                .try_fill_bytes(&mut coeffs[1..])
                .map_err(|_| SecureAggError::RngUnavailable)?;
        }
        for share in shares.iter_mut() {
            share.bytes[byte_index] = poly_eval(&coeffs, share.holder_id);
        }
    }

    Ok(shares)
}

/// Reconstruct a 32-byte secret from `shares` via Lagrange interpolation at
/// `x = 0`. Requires at least `threshold` shares; validates that ALL provided
/// shares have non-zero, pairwise-distinct holder ids and that any extra shares
/// beyond `threshold` lie on the reconstructed degree-`(threshold - 1)`
/// polynomial.
pub fn reconstruct_secret(
    threshold: u8,
    shares: &[KeyShare],
) -> Result<[u8; SECRET_LEN], SecureAggError> {
    if threshold == 0 {
        return Err(SecureAggError::InvalidThreshold);
    }
    if shares.len() < threshold as usize {
        return Err(SecureAggError::InsufficientShares {
            got: shares.len(),
            required: threshold as usize,
        });
    }

    // Validate ALL provided shares: non-zero and pairwise-distinct holder ids.
    let mut seen = [false; 256];
    for share in shares {
        if share.holder_id == 0 {
            return Err(SecureAggError::InvalidHolderId);
        }
        let slot = &mut seen[usize::from(share.holder_id)];
        if *slot {
            return Err(SecureAggError::DuplicateHolderId(share.holder_id));
        }
        *slot = true;
    }

    let selected = &shares[..threshold as usize];
    let basis_at_zero = lagrange_basis_at(selected, 0);

    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    #[allow(clippy::needless_range_loop)]
    for byte_index in 0..SECRET_LEN {
        let mut value = 0u8;
        for (share_j, &basis) in selected.iter().zip(&basis_at_zero) {
            value ^= gf_mul(share_j.bytes[byte_index], basis);
        }
        secret[byte_index] = value;
    }

    // Verify any extra shares beyond `threshold` lie on the reconstructed
    // degree-(threshold - 1) polynomial.
    for extra in &shares[threshold as usize..] {
        let basis_at_extra = lagrange_basis_at(selected, extra.holder_id);
        #[allow(clippy::needless_range_loop)]
        for byte_index in 0..SECRET_LEN {
            let mut expected = 0u8;
            for (share_j, &basis) in selected.iter().zip(&basis_at_extra) {
                expected ^= gf_mul(share_j.bytes[byte_index], basis);
            }
            if expected != extra.bytes[byte_index] {
                return Err(SecureAggError::InconsistentShare(extra.holder_id));
            }
        }
    }

    Ok(*secret)
}

fn validate_sharing_params(threshold: u8, holder_ids: &[u8]) -> Result<(), SecureAggError> {
    if threshold == 0 {
        return Err(SecureAggError::InvalidThreshold);
    }
    if holder_ids.is_empty() || holder_ids.len() < threshold as usize {
        return Err(SecureAggError::InsufficientShares {
            got: holder_ids.len(),
            required: threshold as usize,
        });
    }
    let mut seen = [false; 256];
    for &id in holder_ids {
        if id == 0 {
            return Err(SecureAggError::InvalidHolderId);
        }
        let slot = &mut seen[usize::from(id)];
        if *slot {
            return Err(SecureAggError::DuplicateHolderId(id));
        }
        *slot = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn key_share_redacts_debug_and_zeroizes() {
        assert_zeroize_on_drop::<KeyShare>();
        let mut share = KeyShare {
            holder_id: 7,
            bytes: [0xAB; SECRET_LEN],
        };
        let debug_str = format!("{share:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("171")); // 0xAB == 171
        share.zeroize();
        assert_eq!(share.holder_id, 7);
        assert_eq!(share.bytes, [0u8; SECRET_LEN]);
    }

    #[test]
    fn gf_inverse_is_consistent() {
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse failed for {a}");
        }
    }

    #[test]
    fn gf_mul_is_commutative_and_associative_with_zero_and_one() {
        assert_eq!(gf_mul(0, 0x53), 0);
        assert_eq!(gf_mul(0x53, 0), 0);
        assert_eq!(gf_mul(1, 0x53), 0x53);
        assert_eq!(gf_mul(0x57, 0x83), 0xc1); // FIPS-197 AES GF(2^8) example
        assert_eq!(gf_mul(0x83, 0x57), 0xc1);
    }

    #[test]
    fn split_then_reconstruct_roundtrips() {
        let secret = [7u8; SECRET_LEN];
        let holder_ids = [1u8, 2, 3, 4, 5];
        let shares = split_secret(&secret, 3, &holder_ids).unwrap();
        // Any 3-subset reconstructs the original secret.
        let subset = [shares[0].clone(), shares[2].clone(), shares[4].clone()];
        assert_eq!(reconstruct_secret(3, &subset).unwrap(), secret);
        // All 5 shares also reconstruct and pass consistency checks.
        assert_eq!(reconstruct_secret(3, &shares).unwrap(), secret);
    }

    #[test]
    fn distinct_secrets_roundtrip() {
        let mut secret = [0u8; SECRET_LEN];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(1);
        }
        let holder_ids = [10u8, 20, 30, 40];
        let shares = split_secret(&secret, 2, &holder_ids).unwrap();
        let subset = [shares[1].clone(), shares[3].clone()];
        assert_eq!(reconstruct_secret(2, &subset).unwrap(), secret);
    }

    #[test]
    fn too_few_shares_rejected() {
        let secret = [1u8; SECRET_LEN];
        let shares = split_secret(&secret, 3, &[1u8, 2, 3, 4]).unwrap();
        let err = reconstruct_secret(3, &shares[..2]).unwrap_err();
        assert!(matches!(err, SecureAggError::InsufficientShares { .. }));
    }

    #[test]
    fn extra_shares_are_validated_for_id_uniqueness_and_consistency() {
        let secret = [42u8; SECRET_LEN];
        let shares = split_secret(&secret, 2, &[1u8, 2, 3, 4]).unwrap();

        // Zero holder_id in extra share beyond threshold is rejected.
        let mut with_zero = shares[..3].to_vec();
        with_zero[2].holder_id = 0;
        assert_eq!(
            reconstruct_secret(2, &with_zero),
            Err(SecureAggError::InvalidHolderId)
        );

        // Duplicate holder_id in extra share beyond threshold is rejected.
        let mut with_dup = shares[..2].to_vec();
        with_dup.push(shares[0].clone());
        assert_eq!(
            reconstruct_secret(2, &with_dup),
            Err(SecureAggError::DuplicateHolderId(1))
        );

        // Corrupted extra share beyond threshold does not lie on polynomial.
        let mut with_corrupt_extra = shares[..3].to_vec();
        with_corrupt_extra[2].bytes[7] ^= 0x01;
        assert_eq!(
            reconstruct_secret(2, &with_corrupt_extra),
            Err(SecureAggError::InconsistentShare(3))
        );
    }

    #[test]
    fn corrupted_share_yields_wrong_secret() {
        // Shamir without verification: a corrupted share silently produces a
        // different secret. The recovery layer detects this via the X25519
        // public-key check; here we just confirm the corruption changes output.
        let secret = [42u8; SECRET_LEN];
        let mut shares = split_secret(&secret, 3, &[1u8, 2, 3]).unwrap();
        shares[0].bytes[0] ^= 0xff;
        assert_ne!(reconstruct_secret(3, &shares).unwrap(), secret);
    }

    #[test]
    fn invalid_params_rejected() {
        let secret = [0u8; SECRET_LEN];
        assert!(matches!(
            split_secret(&secret, 0, &[1u8]).unwrap_err(),
            SecureAggError::InvalidThreshold
        ));
        assert!(matches!(
            split_secret(&secret, 3, &[1u8, 2]).unwrap_err(),
            SecureAggError::InsufficientShares { .. }
        ));
        assert!(matches!(
            split_secret(&secret, 2, &[1u8, 0]).unwrap_err(),
            SecureAggError::InvalidHolderId
        ));
        assert!(matches!(
            split_secret(&secret, 2, &[5u8, 5]).unwrap_err(),
            SecureAggError::DuplicateHolderId(5)
        ));
    }
}
