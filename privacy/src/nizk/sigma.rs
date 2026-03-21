use alloc::vec;
use alloc::vec::Vec;
use num_bigint::BigUint;

use crate::commitment::{biguint_bytes, hash_to_biguint};

pub fn challenge_from_biguints(
    domain: &'static [u8],
    values: &[&BigUint],
    extra: &[&[u8]],
) -> BigUint {
    let mut owned = vec![domain.to_vec()];
    for value in values {
        owned.push(biguint_bytes(value));
    }
    for bytes in extra {
        owned.push(bytes.to_vec());
    }
    let refs = owned
        .iter()
        .map(|bytes| bytes.as_slice())
        .collect::<Vec<_>>();
    hash_to_biguint(&refs)
}
