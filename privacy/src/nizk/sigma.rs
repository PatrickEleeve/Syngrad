use alloc::vec;
use alloc::vec::Vec;
use num_bigint::BigUint;

use crate::commitment::{biguint_bytes, hash_to_biguint};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofContext {
    pub task_id: u64,
    pub epoch: u32,
    pub shard_index: u16,
    pub worker: Vec<u8>,
    pub model_hash: [u8; 32],
}

impl ProofContext {
    pub fn new(
        task_id: u64,
        epoch: u32,
        shard_index: u16,
        worker: Vec<u8>,
        model_hash: [u8; 32],
    ) -> Self {
        Self {
            task_id,
            epoch,
            shard_index,
            worker,
            model_hash,
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn transcript_bytes(&self) -> Vec<Vec<u8>> {
        vec![
            b"flchain-proof-context-v1".to_vec(),
            self.task_id.to_be_bytes().to_vec(),
            self.epoch.to_be_bytes().to_vec(),
            self.shard_index.to_be_bytes().to_vec(),
            self.worker.clone(),
            self.model_hash.to_vec(),
        ]
    }
}

pub fn challenge_from_biguints_with_context(
    domain: &'static [u8],
    context: &ProofContext,
    values: &[&BigUint],
    extra: &[&[u8]],
) -> BigUint {
    let mut owned = vec![domain.to_vec()];
    owned.extend(context.transcript_bytes());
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
