use num_bigint::BigUint;
use num_traits::ToPrimitive;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardShare {
    pub shard_index: usize,
    pub prime: u64,
    pub residue: u64,
}

pub fn derive_shares(secret: &BigUint, primes: &[u64]) -> Vec<ShardShare> {
    primes
        .iter()
        .enumerate()
        .map(|(index, prime)| ShardShare {
            shard_index: index,
            prime: *prime,
            residue: (secret % BigUint::from(*prime))
                .to_u64()
                .expect("residue must fit into u64"),
        })
        .collect()
}
