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

use rand::TryRngCore;

use crate::secure_agg::SecureAggError;

/// Length of an X25519 private key (and therefore of each Shamir secret).
pub const SECRET_LEN: usize = 32;

/// Multiply two GF(2^8) elements using the AES reducing polynomial 0x11b.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high_bit = a & 0x80;
        a <<= 1;
        if high_bit != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// Exponentiation in GF(2^8) by square-and-multiply.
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

/// A single holder's share of a 32-byte secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyShare {
    /// Non-zero evaluation point identifying the holder.
    pub holder_id: u8,
    /// The 32 evaluated bytes, one per secret byte.
    pub bytes: [u8; SECRET_LEN],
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

    let mut coeffs = vec![0u8; threshold as usize];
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
/// `x = 0`. Requires at least `threshold` shares with distinct, non-zero
/// holder ids; extra shares beyond the threshold are ignored.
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

    // Take the first `threshold` shares, rejecting zero or duplicate ids.
    let selected = &shares[..threshold as usize];
    for (i, share) in selected.iter().enumerate() {
        if share.holder_id == 0 {
            return Err(SecureAggError::InvalidHolderId);
        }
        for other in &selected[..i] {
            if other.holder_id == share.holder_id {
                return Err(SecureAggError::DuplicateHolderId(share.holder_id));
            }
        }
    }

    let mut secret = [0u8; SECRET_LEN];
    #[allow(clippy::needless_range_loop)]
    for byte_index in 0..SECRET_LEN {
        let mut value = 0u8;
        for (j, share_j) in selected.iter().enumerate() {
            // Lagrange basis L_j(0) = prod_{m != j} x_m / (x_j ^ x_m).
            let mut numerator = 1u8;
            let mut denominator = 1u8;
            for (m, share_m) in selected.iter().enumerate() {
                if m == j {
                    continue;
                }
                numerator = gf_mul(numerator, share_m.holder_id);
                denominator = gf_mul(denominator, share_j.holder_id ^ share_m.holder_id);
            }
            let basis = gf_mul(numerator, gf_inv(denominator));
            value ^= gf_mul(share_j.bytes[byte_index], basis);
        }
        secret[byte_index] = value;
    }

    Ok(secret)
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
    for (i, &id) in holder_ids.iter().enumerate() {
        if id == 0 {
            return Err(SecureAggError::InvalidHolderId);
        }
        if holder_ids[..i].contains(&id) {
            return Err(SecureAggError::DuplicateHolderId(id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_inverse_is_consistent() {
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse failed for {a}");
        }
    }

    #[test]
    fn split_then_reconstruct_roundtrips() {
        let secret = [7u8; SECRET_LEN];
        let holder_ids = [1u8, 2, 3, 4, 5];
        let shares = split_secret(&secret, 3, &holder_ids).unwrap();
        // Any 3-subset reconstructs the original secret.
        let subset = [shares[0], shares[2], shares[4]];
        assert_eq!(reconstruct_secret(3, &subset).unwrap(), secret);
    }

    #[test]
    fn distinct_secrets_roundtrip() {
        let mut secret = [0u8; SECRET_LEN];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(1);
        }
        let holder_ids = [10u8, 20, 30, 40];
        let shares = split_secret(&secret, 2, &holder_ids).unwrap();
        let subset = [shares[1], shares[3]];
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
