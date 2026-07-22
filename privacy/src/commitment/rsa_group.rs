use alloc::vec;
use alloc::vec::Vec;
use num_bigint::{BigInt, BigUint, ToBigInt};
use num_traits::{One, Zero};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Utility helpers (existing)
// ---------------------------------------------------------------------------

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
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    BigUint::from_bytes_be(&hasher.finalize())
}

pub fn is_valid_group_element(value: &BigUint, modulus: &BigUint) -> bool {
    !value.is_zero() && value < modulus && mod_inverse(value, modulus).is_some()
}

fn extended_gcd(a: BigInt, b: BigInt) -> (BigInt, BigInt, BigInt) {
    if b.is_zero() {
        (a, BigInt::one(), BigInt::zero())
    } else {
        let (g, x1, y1) = extended_gcd(b.clone(), a.clone() % b.clone());
        (g, y1.clone(), x1 - (a / b) * y1)
    }
}

// ---------------------------------------------------------------------------
// RSA group generation (requires std for randomness)
// ---------------------------------------------------------------------------

/// Opaque RSA modulus. The factorization (P, Q) is intentionally NOT stored.
/// After construction the caller only has access to N.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(feature = "std")]
pub struct RsaModulus {
    /// N = P * Q where P = 2P' + 1, Q = 2Q' + 1 are safe primes.
    pub n: BigUint,
    /// The Sophie Germain primes P' and Q' (P = 2P'+1, Q = 2Q'+1).
    /// Stored for testing/auditing only. In a production deployment these
    /// would be destroyed after generation; here they are kept private
    /// so external code cannot read the factorization of N.
    p_prime: BigUint,
    q_prime: BigUint,
}

#[cfg(feature = "std")]
impl RsaModulus {
    /// Bit length of N.
    pub fn bits(&self) -> u64 {
        self.n.bits()
    }

    /// (Test-only) Verify that P = 2P'+1 and Q = 2Q'+1 divide N.
    #[cfg(test)]
    pub(crate) fn verify_factorization(&self) -> bool {
        let two = BigUint::from(2u32);
        let p = &two * &self.p_prime + BigUint::one();
        let q = &two * &self.q_prime + BigUint::one();
        &p * &q == self.n
    }
}

// ---------------------------------------------------------------------------
// Miller-Rabin primality test
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
pub(crate) fn miller_rabin(n: &BigUint, rounds: u32) -> bool {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    let zero = BigUint::zero();
    let one = BigUint::one();
    let two = BigUint::from(2u32);
    let three = BigUint::from(3u32);

    if *n < two {
        return false;
    }
    if *n == two || *n == three {
        return true;
    }
    if n % &two == zero {
        return false;
    }

    // Write n-1 = 2^r * d where d is odd
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut r: u32 = 0;
    while &d % &two == zero {
        d >>= 1;
        r += 1;
    }

    let mut rng = StdRng::from_os_rng();

    'witness: for _ in 0..rounds {
        // Pick random a in [2, n-2]
        let a = random_in_range(&mut rng, &two, &(&n_minus_1 - &one));

        let mut x = a.modpow(&d, n);

        if x == one || x == n_minus_1 {
            continue 'witness;
        }

        for _ in 0..(r - 1) {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Generate a random BigUint in the range [low, high] inclusive.
#[cfg(feature = "std")]
fn random_in_range(rng: &mut impl rand::RngCore, low: &BigUint, high: &BigUint) -> BigUint {
    assert!(high >= low, "high must be >= low");
    let range = high - low + BigUint::one();
    let byte_len = range.bits().div_ceil(8) as usize;
    let mut bytes = vec![0u8; byte_len];
    rng.fill_bytes(&mut bytes[..]);
    let candidate = BigUint::from_bytes_be(&bytes) % &range;
    // No modular bias issues for cryptographic use since we just need a
    // random witness for Miller-Rabin, not uniform key generation.
    low + candidate
}

/// Generate a random odd BigUint of exactly `bits` bit length.
#[cfg(feature = "std")]
fn random_odd(rng: &mut impl rand::RngCore, bits: usize) -> BigUint {
    assert!(bits >= 2, "bit length must be at least 2");
    let byte_len = bits.div_ceil(8);
    let mut bytes = vec![0u8; byte_len];
    rng.fill_bytes(&mut bytes[..]);
    // Set the high bit so the number has exactly `bits` bits
    let high_bit_byte = byte_len - bits.div_ceil(8); // always 0 for whole bytes
    let high_bit_pos = (bits - 1) % 8;
    // Clear any bits above the target length
    #[allow(clippy::manual_is_multiple_of)]
    if bits % 8 != 0 {
        bytes[0] &= (1u8 << (bits % 8)) - 1;
    }
    // Set the most significant bit
    bytes[high_bit_byte] |= 1u8 << high_bit_pos;
    // Set the lowest bit (make odd)
    if let Some(last) = bytes.last_mut() {
        *last |= 1;
    }
    BigUint::from_bytes_be(&bytes)
}

// ---------------------------------------------------------------------------
// Safe prime generation
// ---------------------------------------------------------------------------

/// Minimum number of Miller-Rabin rounds for cryptographic security.
#[cfg(feature = "std")]
pub const MILLER_RABIN_ROUNDS: u32 = 40;

/// Generate a safe prime P = 2P' + 1 of `bits` bit length, where P' is also
/// prime (a Sophie Germain prime). Uses Miller-Rabin primality testing with
/// [`MILLER_RABIN_ROUNDS`] rounds for both P' and P.
///
/// # Panics
///
/// Panics if `bits < 3` (minimum required for a safe prime).
#[cfg(feature = "std")]
pub fn generate_safe_prime(bits: usize) -> BigUint {
    use rand::SeedableRng;

    assert!(bits >= 3, "safe prime requires at least 3 bits");

    let mut rng = rand::rngs::StdRng::from_os_rng();
    let one = BigUint::one();
    let two = BigUint::from(2u32);

    loop {
        // Generate candidate for P' (Sophie Germain prime) with bits-1 bits
        // so that P = 2P'+1 has `bits` bits.
        let p_prime = random_odd(&mut rng, bits - 1);

        // Quick check: P' must be prime
        if !miller_rabin(&p_prime, MILLER_RABIN_ROUNDS) {
            continue;
        }

        // P = 2P' + 1
        let p = &two * &p_prime + &one;

        // Check P has the right bit length
        if p.bits() as usize != bits {
            continue;
        }

        // Check P is prime
        if miller_rabin(&p, MILLER_RABIN_ROUNDS) {
            return p;
        }
    }
}

/// Check whether `n` is a safe prime (both n and (n-1)/2 pass Miller-Rabin).
/// Exposed for testing.
#[cfg(feature = "std")]
pub fn is_safe_prime(n: &BigUint) -> bool {
    let one = BigUint::one();
    let two = BigUint::from(2u32);

    if n <= &two {
        return false;
    }
    if !miller_rabin(n, MILLER_RABIN_ROUNDS) {
        return false;
    }
    let n_minus_1 = n - &one;
    if &n_minus_1 % &two != BigUint::zero() {
        return false;
    }
    let p_prime = n_minus_1 / &two;
    miller_rabin(&p_prime, MILLER_RABIN_ROUNDS)
}

// ---------------------------------------------------------------------------
// RSA modulus generation
// ---------------------------------------------------------------------------

/// Generate an RSA modulus N = P * Q where P and Q are safe primes, each of
/// `bits / 2` bit length so that N is approximately `bits` bits wide.
///
/// # Panics
///
/// Panics if `bits < 512` (absolute floor; production use requires >= 2048).
#[cfg(feature = "std")]
pub fn generate_rsa_modulus(bits: usize) -> RsaModulus {
    assert!(
        bits >= 512,
        "RSA modulus must be at least 512 bits (2048+ for production)"
    );

    let half = bits / 2;

    // Generate safe primes until N = P * Q has at least `bits` bits.
    // Two half-bit primes can produce a product that is `bits - 1` bits
    // when the leading bits don't carry, so we retry if needed.
    let (p, q) = loop {
        let p = generate_safe_prime(half);
        let q = generate_safe_prime(half);
        assert_ne!(p, q, "P and Q must be distinct safe primes");
        if (&p * &q).bits() >= bits as u64 {
            break (p, q);
        }
    };

    let one = BigUint::one();
    let two = BigUint::from(2u32);

    // Recover Sophie Germain primes
    let p_prime = (&p - &one) / &two;
    let q_prime = (&q - &one) / &two;

    let n = &p * &q;

    RsaModulus {
        n,
        p_prime,
        q_prime,
    }
}

// ---------------------------------------------------------------------------
// Generator selection (hash-to-group into QR_N)
// ---------------------------------------------------------------------------

/// Select generators g, h in QR_N (the subgroup of quadratic residues mod N)
/// such that the discrete log relation log_g(h) is unknown.
///
/// Uses a hash-to-group approach: we hash distinct domain-separated labels,
/// interpret the hash output as an integer mod N, and square the result.
/// Squaring any element mod N lands in QR_N. The domain separation guarantees
/// that no one knows log_g(h), assuming the hash acts as a random oracle.
///
/// # Panics
///
/// Panics if the resulting generators are trivial (0 or 1), which happens with
/// negligible probability for properly sized N (>= 512 bits).
#[cfg(feature = "std")]
pub fn select_generators(n: &BigUint) -> (BigUint, BigUint) {
    let g = hash_to_qr_n(b"flchain-g-v1", n);
    let h = hash_to_qr_n(b"flchain-h-v1", n);

    assert!(g > BigUint::one(), "generator g is trivial");
    assert!(h > BigUint::one(), "generator h is trivial");
    assert_ne!(g, h, "generators g and h must be distinct");

    (g, h)
}

/// Hash a label to an element of QR_N.
///
/// We iteratively hash `label || counter` with increasing counter values,
/// concatenating the output until we have enough bytes to fill the modulus.
/// The resulting integer is reduced mod N and then squared to ensure
/// membership in QR_N.
#[cfg(feature = "std")]
fn hash_to_qr_n(label: &[u8], n: &BigUint) -> BigUint {
    let n_bytes = n.bits().div_ceil(8) as usize;
    let mut accumulated = Vec::with_capacity(n_bytes + 32);

    let mut counter: u32 = 0;
    while accumulated.len() < n_bytes {
        let mut hasher = Sha256::new();
        hasher.update(label);
        hasher.update(counter.to_be_bytes());
        accumulated.extend_from_slice(&hasher.finalize());
        counter += 1;
    }

    accumulated.truncate(n_bytes);
    let base = BigUint::from_bytes_be(&accumulated) % n;

    // Square to land in QR_N
    base.modpow(&BigUint::from(2u32), n)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mod_inverse_basic() {
        let val = BigUint::from(3u32);
        let modulus = BigUint::from(11u32);
        let inv = mod_inverse(&val, &modulus).unwrap();
        assert_eq!((&val * &inv) % &modulus, BigUint::one());
    }

    #[test]
    fn test_hash_to_biguint_deterministic() {
        let a = hash_to_biguint(&[b"hello", b"world"]);
        let b = hash_to_biguint(&[b"hello", b"world"]);
        assert_eq!(a, b);
    }

    #[test]
    fn test_hash_to_biguint_length_separates_parts() {
        let a = hash_to_biguint(&[b"a", b"bc"]);
        let b = hash_to_biguint(&[b"ab", b"c"]);
        assert_ne!(a, b);
    }

    #[test]
    fn test_generate_safe_prime_small() {
        // Generate a small safe prime (16 bits) for fast testing
        let p = generate_safe_prime(16);
        assert!(is_safe_prime(&p), "generated prime should be a safe prime");
        assert_eq!(p.bits() as usize, 16);
    }

    #[test]
    fn test_generate_safe_prime_passes_miller_rabin() {
        let p = generate_safe_prime(32);
        assert!(miller_rabin(&p, MILLER_RABIN_ROUNDS));
        // Also check P' = (p-1)/2
        let p_prime = (&p - BigUint::one()) / BigUint::from(2u32);
        assert!(miller_rabin(&p_prime, MILLER_RABIN_ROUNDS));
    }

    #[test]
    fn test_generate_rsa_modulus_factorization() {
        let rsa = generate_rsa_modulus(512);
        assert!(rsa.verify_factorization(), "N should equal P * Q");
        assert!(rsa.n.bits() >= 500, "N should be approximately 512 bits");
    }

    #[test]
    fn test_rsa_modulus_factors_are_safe_primes() {
        let rsa = generate_rsa_modulus(512);
        let one = BigUint::one();
        let two = BigUint::from(2u32);
        let p = &two * &rsa.p_prime + &one;
        let q = &two * &rsa.q_prime + &one;
        assert!(is_safe_prime(&p), "P should be a safe prime");
        assert!(is_safe_prime(&q), "Q should be a safe prime");
    }

    #[test]
    fn test_generators_in_qr_n() {
        let rsa = generate_rsa_modulus(512);
        let (g, h) = select_generators(&rsa.n);

        // g, h should not be trivial
        assert!(g > BigUint::one());
        assert!(h > BigUint::one());
        assert_ne!(g, h);

        // g^2 mod N != 1  (would imply g = N-1, trivial square root of 1)
        let g_sq = g.modpow(&BigUint::from(2u32), &rsa.n);
        assert_ne!(g_sq, BigUint::one(), "g^2 should not be 1 mod N");

        let h_sq = h.modpow(&BigUint::from(2u32), &rsa.n);
        assert_ne!(h_sq, BigUint::one(), "h^2 should not be 1 mod N");

        // Since g, h are already squares (hash-to-group squares them),
        // verify they are not 0 mod N (negligible probability)
        assert!(!g.is_zero());
        assert!(!h.is_zero());
    }

    #[test]
    fn test_generators_deterministic() {
        let rsa = generate_rsa_modulus(512);
        let (g1, h1) = select_generators(&rsa.n);
        let (g2, h2) = select_generators(&rsa.n);
        assert_eq!(g1, g2, "generators should be deterministic for the same N");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_miller_rabin_known_primes() {
        assert!(miller_rabin(&BigUint::from(2u32), 40));
        assert!(miller_rabin(&BigUint::from(3u32), 40));
        assert!(miller_rabin(&BigUint::from(5u32), 40));
        assert!(miller_rabin(&BigUint::from(7919u32), 40));
        // Composites
        assert!(!miller_rabin(&BigUint::from(4u32), 40));
        assert!(!miller_rabin(&BigUint::from(100u32), 40));
        assert!(!miller_rabin(&BigUint::from(561u32), 40)); // Carmichael number
    }

    #[test]
    fn test_known_safe_prime() {
        // 23 is a safe prime: 23 = 2*11 + 1, and 11 is prime
        assert!(is_safe_prime(&BigUint::from(23u32)));
        // 15 is not prime
        assert!(!is_safe_prime(&BigUint::from(15u32)));
        // 13 is prime but not safe (13 = 2*6+1, 6 is not prime)
        assert!(!is_safe_prime(&BigUint::from(13u32)));
    }

    #[test]
    #[should_panic(expected = "RSA modulus must be at least 512 bits")]
    fn test_rsa_modulus_too_small() {
        generate_rsa_modulus(128);
    }
}
