use alloc::vec::Vec;
use num_bigint::BigUint;
use num_traits::One;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicParams {
    pub rsa_modulus: BigUint,
    pub generator_g: BigUint,
    pub generator_h: BigUint,
    pub lift_prime: u64,
    pub crt_primes: Vec<u64>,
    pub threshold: usize,
    pub p_min: BigUint,
    pub randomness_bound_l: u64,
}

/// Errors that can occur during parameter generation or validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamError {
    /// RSA modulus is malformed or too small even for internal arithmetic.
    InvalidModulus,
    /// RSA modulus is below the minimum production bit length.
    ModulusTooSmall { bits: u32, minimum: u64 },
    /// Generators g and h are equal (discrete log relation is known: it's 1).
    GeneratorsEqual,
    /// A generator is trivial (0 or 1 mod N).
    TrivialGenerator,
    /// A generator is not in the residue class range `[2, N)`.
    GeneratorOutOfRange,
    /// A generator is not invertible modulo the RSA modulus.
    GeneratorNotCoprime,
    /// A CRT or lift prime is not actually prime.
    NonPrimeParameter { value: u64 },
    /// The CRT / lift prime set contains a duplicate.
    DuplicatePrime { prime: u64 },
    /// A CRT prime shares a factor with the RSA modulus.
    PrimeNotCoprime { prime: u64 },
    /// `p_min` does not match the product of the threshold smallest shard primes.
    InvalidPMin,
    /// `randomness_bound_l` must be positive.
    InvalidRandomnessBound,
    /// `lift_prime * randomness_bound_l` is not comfortably below `p_min`:
    /// the VSS lift `S = s + u * p_0` would overflow the CRT reconstruction
    /// bound, so `prove_secret` would reject-sample forever (or, worse,
    /// commit to a value the range proof cannot cover).
    InvalidLiftBound,
    /// `num_shards` is zero.
    ZeroShards,
    /// `privacy_threshold` is invalid (zero or greater than `num_shards`).
    InvalidThreshold,
    /// The number of available shard primes is insufficient.
    InsufficientPrimes { requested: usize, available: usize },
    /// The RSA modulus is even (cannot be a two-prime composite of odd primes).
    ModulusEven,
    /// The RSA modulus is (probably) prime — not a composite at all.
    ModulusPrime,
    /// The RSA modulus is a perfect power b^k, k >= 2.
    ModulusPerfectPower,
    /// The RSA modulus has a small prime factor.
    ModulusSmallFactor { prime: u64 },
    /// The generators are not the canonical hash-to-QR_N derivation from N.
    /// A substituted pair may carry a known discrete-log relation, letting
    /// the ceremony operator equivocate commitment openings.
    NonCanonicalGenerators,
}

#[cfg(feature = "std")]
impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidModulus => write!(f, "RSA modulus is invalid"),
            Self::ModulusTooSmall { bits, minimum } => {
                write!(f, "RSA modulus is {bits} bits, minimum is {minimum}")
            }
            Self::GeneratorsEqual => write!(f, "generators g and h are equal"),
            Self::TrivialGenerator => write!(f, "generator is trivial (0 or 1)"),
            Self::GeneratorOutOfRange => write!(f, "generator is outside [2, N)"),
            Self::GeneratorNotCoprime => write!(f, "generator is not coprime with RSA modulus"),
            Self::NonPrimeParameter { value } => write!(f, "parameter {value} is not prime"),
            Self::DuplicatePrime { prime } => write!(f, "prime {prime} is duplicated"),
            Self::PrimeNotCoprime { prime } => {
                write!(f, "CRT prime {prime} is not coprime with RSA modulus")
            }
            Self::InvalidPMin => write!(f, "p_min does not match threshold smallest CRT primes"),
            Self::InvalidRandomnessBound => write!(f, "randomness_bound_l must be positive"),
            Self::InvalidLiftBound => write!(
                f,
                "lift_prime * randomness_bound_l must stay below p_min (VSS lift bound)"
            ),
            Self::ZeroShards => write!(f, "num_shards must be positive"),
            Self::InvalidThreshold => write!(f, "invalid threshold"),
            Self::InsufficientPrimes {
                requested,
                available,
            } => {
                write!(
                    f,
                    "need {requested} shard primes but only {available} available"
                )
            }
            Self::ModulusEven => write!(f, "RSA modulus is even"),
            Self::ModulusPrime => write!(f, "RSA modulus is prime, not a composite"),
            Self::ModulusPerfectPower => write!(f, "RSA modulus is a perfect power"),
            Self::ModulusSmallFactor { prime } => {
                write!(f, "RSA modulus has small factor {prime}")
            }
            Self::NonCanonicalGenerators => write!(
                f,
                "generators are not the canonical hash-to-QR_N derivation from N"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ParamError {}

impl PublicParams {
    /// Minimum RSA modulus bit length for production use.
    /// Demo parameters use a trivially-factorable modulus and MUST NOT be
    /// deployed on any public network.
    pub const MIN_PRODUCTION_MODULUS_BITS: u64 = 2048;

    /// Returns `true` when these parameters use the hardcoded demo modulus
    /// (which is trivially factorable and provides no cryptographic security).
    pub fn is_demo(&self) -> bool {
        self.rsa_modulus.bits() < Self::MIN_PRODUCTION_MODULUS_BITS
    }

    /// Validate that these parameters are internally consistent.
    ///
    /// Checks:
    /// - RSA modulus is non-trivial
    /// - Generators g and h are distinct, non-trivial, in-range, and invertible
    /// - CRT and lift primes are prime, unique, and coprime with the RSA modulus
    /// - `p_min` matches the threshold-smallest CRT-prime product
    /// - All CRT primes are coprime with the RSA modulus
    /// - Threshold is valid with respect to the number of shards
    ///
    /// This method intentionally permits small demo moduli. Use [`validate`] or
    /// [`validate_with_policy`] for production admission checks.
    pub fn validate_structure(&self) -> Result<(), ParamError> {
        if self.rsa_modulus <= BigUint::from(3u8) {
            return Err(ParamError::InvalidModulus);
        }

        if self.generator_g <= BigUint::one() || self.generator_h <= BigUint::one() {
            return Err(ParamError::TrivialGenerator);
        }

        if self.generator_g >= self.rsa_modulus || self.generator_h >= self.rsa_modulus {
            return Err(ParamError::GeneratorOutOfRange);
        }

        if self.generator_g == self.generator_h {
            return Err(ParamError::GeneratorsEqual);
        }

        if gcd_biguint(&self.generator_g, &self.rsa_modulus) != BigUint::one()
            || gcd_biguint(&self.generator_h, &self.rsa_modulus) != BigUint::one()
        {
            return Err(ParamError::GeneratorNotCoprime);
        }

        if self.crt_primes.is_empty() {
            return Err(ParamError::ZeroShards);
        }

        if self.threshold == 0 || self.threshold > self.crt_primes.len() {
            return Err(ParamError::InvalidThreshold);
        }

        if self.randomness_bound_l == 0 {
            return Err(ParamError::InvalidRandomnessBound);
        }

        // Paper constraint p_0 * L << P_min. `generate()` derives a safe L,
        // but externally supplied parameters (`from_components`, the PyO3
        // boundary, a task's on-chain params) were never checked: an L too
        // large makes the lifted secret exceed P_min for essentially every
        // draw, and `prove_secret`'s rejection sampling then spins forever.
        if !self.p_min.is_zero() {
            let lift_span = BigUint::from(self.lift_prime) * BigUint::from(self.randomness_bound_l);
            if lift_span >= self.p_min {
                return Err(ParamError::InvalidLiftBound);
            }
        }

        let mut all_primes = Vec::with_capacity(self.crt_primes.len() + 1);
        all_primes.push(self.lift_prime);
        all_primes.extend(self.crt_primes.iter().copied());
        for (idx, &prime) in all_primes.iter().enumerate() {
            if !is_prime_u64(prime) {
                return Err(ParamError::NonPrimeParameter { value: prime });
            }
            if all_primes[..idx].contains(&prime) {
                return Err(ParamError::DuplicatePrime { prime });
            }
        }

        for &prime in &self.crt_primes {
            let p = BigUint::from(prime);
            if gcd_biguint(&p, &self.rsa_modulus) != BigUint::one() {
                return Err(ParamError::PrimeNotCoprime { prime });
            }
        }

        // Also check lift_prime
        let lp = BigUint::from(self.lift_prime);
        if gcd_biguint(&lp, &self.rsa_modulus) != BigUint::one() {
            return Err(ParamError::PrimeNotCoprime {
                prime: self.lift_prime,
            });
        }

        let mut smallest = self.crt_primes.clone();
        smallest.sort_unstable();
        let expected_p_min = smallest
            .iter()
            .take(self.threshold)
            .fold(BigUint::one(), |acc, &prime| acc * BigUint::from(prime));
        if self.p_min != expected_p_min {
            return Err(ParamError::InvalidPMin);
        }

        Ok(())
    }

    /// Validate parameters for a deployment policy.
    ///
    /// Set `allow_insecure_demo` only in tests and local development networks.
    /// Production networks must pass `false`, which enforces a 2048-bit minimum
    /// RSA modulus and therefore rejects the hardcoded demo parameters.
    pub fn validate_with_policy(&self, allow_insecure_demo: bool) -> Result<(), ParamError> {
        self.validate_structure()?;
        if !allow_insecure_demo && self.rsa_modulus.bits() < Self::MIN_PRODUCTION_MODULUS_BITS {
            return Err(ParamError::ModulusTooSmall {
                bits: self.rsa_modulus.bits() as u32,
                minimum: Self::MIN_PRODUCTION_MODULUS_BITS,
            });
        }
        // A3 (docs/PRODUCTION_READINESS.md) strict admission checks for
        // externally generated production parameters. std-only: the wasm
        // runtime keeps the structural + ceremony-binding checks; these
        // deep checks run in validator tooling and the PyO3 wheel.
        #[cfg(feature = "std")]
        if !allow_insecure_demo {
            self.validate_external_modulus()?;
        }
        Ok(())
    }

    /// Deep structural checks on an externally generated modulus plus the
    /// canonical-generator requirement (A3). The ONLY property left to the
    /// off-chain multi-party ceremony evidence is that nobody knows the
    /// factorization of N.
    #[cfg(feature = "std")]
    pub fn validate_external_modulus(&self) -> Result<(), ParamError> {
        use num_traits::Zero;

        use super::rsa_group::{miller_rabin, select_generators};

        if (&self.rsa_modulus % 2u32).is_zero() {
            return Err(ParamError::ModulusEven);
        }
        for prime in small_primes_below(100_000) {
            if (&self.rsa_modulus % prime).is_zero() {
                return Err(ParamError::ModulusSmallFactor { prime });
            }
        }
        if miller_rabin(&self.rsa_modulus, 64) {
            return Err(ParamError::ModulusPrime);
        }
        if is_perfect_power(&self.rsa_modulus) {
            return Err(ParamError::ModulusPerfectPower);
        }
        let (canonical_g, canonical_h) = select_generators(&self.rsa_modulus);
        if self.generator_g != canonical_g || self.generator_h != canonical_h {
            return Err(ParamError::NonCanonicalGenerators);
        }
        Ok(())
    }

    /// Validate parameters for production admission.
    pub fn validate(&self) -> Result<(), ParamError> {
        self.validate_with_policy(false)
    }

    /// Generate production-quality public parameters using cryptographically
    /// secure RSA group generation.
    ///
    /// # Parameters
    ///
    /// - `rsa_bits`: Bit length of the RSA modulus N (minimum 2048).
    /// - `num_shards`: Number of model shards (determines CRT primes p_1..p_n).
    /// - `privacy_threshold`: Maximum number of colluding shards that learn
    ///   nothing about the secret. Must satisfy `0 < privacy_threshold <= num_shards`.
    /// - `secret_bits`: Bit length of the secret space modulus p_0 (lift prime).
    ///   Determines the dynamic range for quantized gradient values.
    ///
    /// # Panics
    ///
    /// Panics if `rsa_bits < 2048`, `num_shards == 0`, or `privacy_threshold`
    /// is out of range.
    #[cfg(feature = "std")]
    pub fn generate(
        rsa_bits: u32,
        num_shards: usize,
        privacy_threshold: usize,
        secret_bits: u32,
    ) -> Self {
        use super::rsa_group::{generate_rsa_modulus, select_generators};

        assert!(
            rsa_bits >= Self::MIN_PRODUCTION_MODULUS_BITS as u32,
            "RSA modulus must be at least {} bits for production use",
            Self::MIN_PRODUCTION_MODULUS_BITS,
        );
        assert!(num_shards > 0, "num_shards must be positive");
        assert!(
            privacy_threshold > 0 && privacy_threshold <= num_shards,
            "privacy_threshold must be in [1, num_shards]"
        );

        // 1. Generate RSA modulus (safe primes)
        let rsa_mod = generate_rsa_modulus(rsa_bits as usize);

        // 2. Select generators in QR_N via hash-to-group
        let (g, h) = select_generators(&rsa_mod.n);

        // 3. Select CRT primes
        //
        // We need num_shards + 1 pairwise-coprime primes: p_0 (lift prime for
        // the secret space) and p_1..p_n (one per shard). All must be coprime
        // with N. We use a table of small primes, starting from those large
        // enough to cover the secret space.
        let primes = select_crt_primes(num_shards, secret_bits, &rsa_mod.n);
        let lift_prime = primes[0];
        let crt_primes: Vec<u64> = primes[1..].to_vec();

        // 4. Compute P_min = min over T-subsets of product of T primes
        //    where T = num_shards - privacy_threshold + 1 (reconstruction threshold).
        //    The minimum product comes from the T smallest primes.
        let reconstruction_threshold = num_shards - privacy_threshold + 1;
        let mut sorted_primes = crt_primes.clone();
        sorted_primes.sort_unstable();
        let p_min = sorted_primes
            .iter()
            .take(reconstruction_threshold)
            .fold(BigUint::one(), |acc, &p| acc * BigUint::from(p));

        // 5. Compute randomness bound L such that p_0 * L << P_min
        //    We set L = floor(P_min / (p_0 * 2^security_slack)) to leave room.
        //    Security slack = 128 bits.
        let security_slack = BigUint::one() << 128u32;
        let denominator = BigUint::from(lift_prime) * &security_slack;
        let randomness_bound_l = if p_min > denominator {
            let l_big = &p_min / &denominator;
            // Clamp to u64 -- for very large primes this may saturate, but
            // with the small-prime CRT construction below it fits easily.
            u64::try_from(l_big).unwrap_or(u64::MAX)
        } else {
            // P_min is small relative to the slack; use L=1 (minimal randomness).
            1
        };

        Self {
            rsa_modulus: rsa_mod.n,
            generator_g: g,
            generator_h: h,
            lift_prime,
            crt_primes,
            threshold: reconstruction_threshold,
            p_min,
            randomness_bound_l,
        }
    }

    /// Structure-valid parameters with a >= 2048-bit modulus, for TESTS ONLY.
    ///
    /// The modulus is a deterministic odd composite with NO hidden
    /// factorization guarantee — it merely passes `validate_with_policy(false)`
    /// (production width + structural checks) without the multi-minute
    /// safe-prime search of [`PublicParams::generate`]. Used by the fl-pow /
    /// runtime CI tests that assert the production genesis policy rejects
    /// demo parameters yet accepts ceremony-bound production-width payloads.
    /// NEVER deploy these parameters.
    ///
    /// std-gated: the `OnceLock` cache (and the callers — host-side tests)
    /// need std, and the WASM runtime must never embed a known-factorization
    /// modulus generator anyway.
    #[cfg(feature = "std")]
    pub fn insecure_wide_for_tests(num_shards: usize, threshold: usize) -> Self {
        use std::sync::OnceLock;

        use super::rsa_group::{miller_rabin, select_generators};

        let demo = Self::demo(num_shards, threshold);
        // A production-WIDTH modulus that passes the A3 strict admission
        // checks (odd two-prime composite, no small factors, canonical
        // hash-derived generators) while remaining INSECURE: the factors
        // are deterministic public next-primes from fixed seeds, so the
        // factorization is known to everyone. Test-only by construction.
        static WIDE: OnceLock<(BigUint, BigUint, BigUint)> = OnceLock::new();
        let (modulus, g, h) = WIDE.get_or_init(|| {
            fn next_prime(mut candidate: BigUint) -> BigUint {
                if (&candidate % 2u32) == BigUint::zero() {
                    candidate += BigUint::one();
                }
                loop {
                    if miller_rabin(&candidate, 32) {
                        return candidate;
                    }
                    candidate += BigUint::from(2u8);
                }
            }
            // Seeds at 3 * 2^1022 so the product clears 2^2047 (full
            // 2048-bit width, above the is_demo() floor).
            let p = next_prime((BigUint::from(3u8) << 1022u32) + BigUint::from(0x1234_5679u32));
            let q = next_prime((BigUint::from(3u8) << 1022u32) + BigUint::from(0x0bad_c0dfu32));
            let n = &p * &q;
            let (g, h) = select_generators(&n);
            (n, g, h)
        });
        Self {
            rsa_modulus: modulus.clone(),
            generator_g: g.clone(),
            generator_h: h.clone(),
            ..demo
        }
    }

    pub fn demo(num_shards: usize, threshold: usize) -> Self {
        const SHARD_PRIMES: [u64; 12] = [59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107];

        assert!(num_shards > 0, "num_shards must be positive");
        assert!(
            threshold > 0 && threshold <= num_shards,
            "invalid threshold"
        );

        let crt_primes = SHARD_PRIMES[..num_shards].to_vec();
        let mut smallest = crt_primes.clone();
        smallest.sort_unstable();
        let p_min = smallest
            .iter()
            .take(threshold)
            .fold(BigUint::one(), |acc, prime| acc * BigUint::from(*prime));
        let p_min_u64 = u64::try_from(&p_min).expect("demo P_min must fit into u64");
        let lift_prime = largest_demo_lift_prime(p_min_u64, &crt_primes);
        let randomness_bound_l = ((p_min_u64.saturating_sub(1)) / lift_prime).max(1);

        Self {
            rsa_modulus: BigUint::parse_bytes(b"9516311845790656153499716760847001433441357", 10)
                .expect("valid demo modulus"),
            generator_g: BigUint::from(5u32),
            generator_h: BigUint::from(7u32),
            lift_prime,
            crt_primes,
            threshold,
            p_min,
            randomness_bound_l,
        }
    }
}

/// Euclidean GCD for BigUint.
/// Odd primes below `bound` (trial-division screen for external moduli).
#[cfg(feature = "std")]
fn small_primes_below(bound: u64) -> Vec<u64> {
    let bound = bound as usize;
    let mut sieve = vec![true; bound];
    sieve[0] = false;
    if bound > 1 {
        sieve[1] = false;
    }
    let mut i = 2usize;
    while i * i < bound {
        if sieve[i] {
            let mut j = i * i;
            while j < bound {
                sieve[j] = false;
                j += i;
            }
        }
        i += 1;
    }
    (3..bound).filter(|&i| sieve[i]).map(|i| i as u64).collect()
}

/// Whether `n == b^k` for some `k >= 2` (binary search per exponent).
#[cfg(feature = "std")]
fn is_perfect_power(n: &BigUint) -> bool {
    use num_traits::One;

    if n.bits() < 2 {
        return false;
    }
    let max_k = n.bits() as u32;
    for k in 2..=max_k {
        let mut low = BigUint::one();
        let mut high = BigUint::one() << (n.bits() as u32 / k + 1);
        while low <= high {
            let mid: BigUint = (&low + &high) >> 1;
            let power = mid.pow(k);
            match power.cmp(n) {
                core::cmp::Ordering::Equal => return true,
                core::cmp::Ordering::Less => low = &mid + 1u32,
                core::cmp::Ordering::Greater => {
                    if mid.is_zero() {
                        break;
                    }
                    high = &mid - 1u32;
                }
            }
        }
    }
    false
}

fn gcd_biguint(a: &BigUint, b: &BigUint) -> BigUint {
    let mut a = a.clone();
    let mut b = b.clone();
    while !b.is_zero() {
        let t = b.clone();
        b = &a % &b;
        a = t;
    }
    a
}

use num_traits::Zero;

/// Select `num_shards + 1` pairwise-coprime primes for CRT.
///
/// The first prime (p_0) is the secret-space modulus and must be at least
/// `2^secret_bits`. The remaining primes are shard primes. All must be
/// coprime with `n` (the RSA modulus). We use consecutive primes from a
/// sieve starting above `2^secret_bits`.
#[cfg(feature = "std")]
fn select_crt_primes(num_shards: usize, secret_bits: u32, n: &BigUint) -> Vec<u64> {
    let needed = num_shards + 1; // p_0 + p_1..p_n
    let start = if secret_bits < 16 {
        // For testing with small secret_bits, start from a reasonable floor
        53u64
    } else {
        1u64 << secret_bits.min(62)
    };

    let mut primes = Vec::with_capacity(needed);
    let mut candidate = start | 1; // make odd

    while primes.len() < needed {
        if is_prime_u64(candidate) {
            // Ensure coprime with N
            let p = BigUint::from(candidate);
            if gcd_biguint(&p, n) == BigUint::one() {
                primes.push(candidate);
            }
        }
        candidate += 2;
    }

    primes
}

/// Deterministic trial-division primality test for small (u64) values.
#[allow(clippy::manual_is_multiple_of)]
pub fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n < 4 {
        return true;
    }
    if n % 2 == 0 || n % 3 == 0 {
        return false;
    }
    let mut i = 5u64;
    // Use checked multiplication: `i * i` would overflow u64 for n near
    // u64::MAX (wrong result in release, panic in debug). When the square
    // overflows n, no further factor can divide n, so we are done.
    while i.checked_mul(i).map(|sq| sq <= n).unwrap_or(false) {
        if n % i == 0 || n % (i + 2) == 0 {
            return false;
        }
        i += 6;
    }
    true
}

/// Largest prime below `upper_bound` that is not one of the shard primes —
/// used to derive the demo lift prime `p_0`.
#[allow(clippy::manual_is_multiple_of)]
pub fn largest_demo_lift_prime(upper_bound: u64, shard_primes: &[u64]) -> u64 {
    let mut candidate = upper_bound.saturating_sub(1);
    if candidate % 2 == 0 {
        candidate = candidate.saturating_sub(1);
    }
    while candidate >= 3 {
        if is_prime_u64(candidate) && !shard_primes.contains(&candidate) {
            return candidate;
        }
        candidate = candidate.saturating_sub(2);
    }
    2
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_demo_params_basic() {
        let pp = PublicParams::demo(4, 3);
        assert!(pp.is_demo());
        assert!(pp.validate_structure().is_ok());
        assert_eq!(pp.crt_primes.len(), 4);
        assert_eq!(pp.threshold, 3);
    }

    #[test]
    fn test_demo_params_are_not_production_valid() {
        let pp = PublicParams::demo(4, 3);
        assert!(pp.validate().is_err());
        assert!(pp.validate_with_policy(true).is_ok());
        assert_eq!(
            pp.validate_with_policy(false).unwrap_err(),
            ParamError::ModulusTooSmall {
                bits: pp.rsa_modulus.bits() as u32,
                minimum: PublicParams::MIN_PRODUCTION_MODULUS_BITS,
            }
        );
    }

    #[test]
    fn test_validate_structure_rejects_bad_generators() {
        let mut pp = PublicParams::demo(4, 3);
        pp.generator_h = pp.generator_g.clone();
        assert_eq!(
            pp.validate_structure().unwrap_err(),
            ParamError::GeneratorsEqual
        );

        let mut pp = PublicParams::demo(4, 3);
        pp.generator_g = BigUint::one();
        assert_eq!(
            pp.validate_structure().unwrap_err(),
            ParamError::TrivialGenerator
        );
    }

    #[test]
    fn test_validate_structure_rejects_bad_crt_metadata() {
        let mut pp = PublicParams::demo(4, 3);
        pp.crt_primes[1] = pp.crt_primes[0];
        assert_eq!(
            pp.validate_structure().unwrap_err(),
            ParamError::DuplicatePrime {
                prime: pp.crt_primes[0],
            }
        );

        let mut pp = PublicParams::demo(4, 3);
        pp.p_min += BigUint::one();
        assert_eq!(
            pp.validate_structure().unwrap_err(),
            ParamError::InvalidPMin
        );
    }

    #[test]
    #[ignore = "generates 2048-bit RSA safe primes; run explicitly for production parameter smoke tests"]
    fn test_generate_params_valid() {
        // Use the production minimum. This is intentionally ignored in the
        // default suite because safe-prime generation is CPU-expensive.
        let pp = PublicParams::generate(2048, 4, 2, 8);
        assert!(!pp.is_demo());
        assert!(pp.validate().is_ok(), "generated params should be valid");
        assert_eq!(pp.crt_primes.len(), 4);
        assert!(pp.generator_g != pp.generator_h);
        assert!(pp.generator_g > BigUint::one());
        assert!(pp.generator_h > BigUint::one());
        assert!(pp.rsa_modulus.bits() >= 2048);
    }

    #[test]
    #[ignore = "generates 2048-bit RSA safe primes; run explicitly for production parameter smoke tests"]
    fn test_generate_params_coprimality() {
        let pp = PublicParams::generate(2048, 3, 2, 8);
        // All CRT primes must be coprime with N
        for &prime in &pp.crt_primes {
            let p = BigUint::from(prime);
            assert_eq!(gcd_biguint(&p, &pp.rsa_modulus), BigUint::one());
        }
        // lift_prime too
        let lp = BigUint::from(pp.lift_prime);
        assert_eq!(gcd_biguint(&lp, &pp.rsa_modulus), BigUint::one());
    }

    #[test]
    fn wide_params_match_cross_language_goldens() {
        // sha256 over the lowercase-hex encodings — the same goldens are
        // asserted by fl/tests/test_ceremony.py, proving the Python
        // hash-to-QR_N port is byte-identical to select_generators.
        use sha2::{Digest, Sha256};
        let pp = PublicParams::insecure_wide_for_tests(1, 1);
        let sha = |v: &BigUint| {
            let mut hasher = Sha256::new();
            hasher.update(format!("{v:x}").as_bytes());
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            sha(&pp.rsa_modulus),
            "c6b1cf49ca3583ae6847dafd92eb7e8588ac36cabcd49d35fd08ce65c915f353"
        );
        assert_eq!(
            sha(&pp.generator_g),
            "411a9fa4595e495d04259673411064ad98a1fcfc70117ef30daa3b0c94203746"
        );
        assert_eq!(
            sha(&pp.generator_h),
            "bf70d56a1298c53c2c95685d187f42922ab044169f2c165f23107e9e43133562"
        );
    }

    #[test]
    fn insecure_wide_for_tests_passes_production_policy() {
        let pp = PublicParams::insecure_wide_for_tests(4, 3);
        assert!(!pp.is_demo());
        assert!(pp.rsa_modulus.bits() >= 2048);
        assert!(pp.validate().is_ok());
        // Deterministic: two invocations agree (tests may hardcode hashes).
        assert_eq!(pp, PublicParams::insecure_wide_for_tests(4, 3));
    }

    #[test]
    fn test_gcd_biguint() {
        assert_eq!(
            gcd_biguint(&BigUint::from(12u32), &BigUint::from(8u32)),
            BigUint::from(4u32)
        );
        assert_eq!(
            gcd_biguint(&BigUint::from(7u32), &BigUint::from(13u32)),
            BigUint::one()
        );
    }

    #[test]
    fn test_is_prime_u64() {
        assert!(is_prime_u64(2));
        assert!(is_prime_u64(3));
        assert!(is_prime_u64(53));
        assert!(is_prime_u64(7919));
        assert!(!is_prime_u64(0));
        assert!(!is_prime_u64(1));
        assert!(!is_prime_u64(4));
        assert!(!is_prime_u64(100));
    }

    #[test]
    #[should_panic(expected = "RSA modulus must be at least 2048 bits")]
    fn test_generate_rejects_small_modulus() {
        PublicParams::generate(1024, 4, 2, 8);
    }

    #[test]
    #[should_panic(expected = "num_shards must be positive")]
    fn test_generate_rejects_zero_shards() {
        PublicParams::generate(2048, 0, 0, 8);
    }
}
