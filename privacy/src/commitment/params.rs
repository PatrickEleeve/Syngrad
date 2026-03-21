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

impl PublicParams {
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

        Self {
            rsa_modulus: BigUint::parse_bytes(b"9516311845790656153499716760847001433441357", 10)
                .expect("valid demo modulus"),
            generator_g: BigUint::from(5u32),
            generator_h: BigUint::from(7u32),
            lift_prime: 53,
            crt_primes,
            threshold,
            p_min,
            randomness_bound_l: 1_000_000,
        }
    }
}
