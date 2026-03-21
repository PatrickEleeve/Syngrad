use sha2::{Digest, Sha256};
use sp_runtime::Perbill;

use crate::VrfOutput;

pub fn evaluate(output: &VrfOutput, block_hash: &[u8; 32]) -> Perbill {
    let mut hasher = Sha256::new();
    hasher.update(output);
    hasher.update(block_hash);
    let digest = hasher.finalize();
    let sample = u64::from_be_bytes(digest[..8].try_into().expect("8-byte digest"));
    Perbill::from_rational(sample, u64::MAX)
}
