use sha2::{Digest, Sha256};

pub fn derive_pairwise_mask(worker_id: &str, peer_id: &str, round: u64) -> i64 {
    let (left, right, sign) = if worker_id <= peer_id {
        (worker_id, peer_id, 1i64)
    } else {
        (peer_id, worker_id, -1i64)
    };
    let mut hasher = Sha256::new();
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    hasher.update(round.to_be_bytes());
    let digest = hasher.finalize();
    let magnitude = u64::from_be_bytes(digest[..8].try_into().expect("8-byte mask")) % 10_000;
    (magnitude as i64) * sign
}

pub fn mask_scalar(value: i64, worker_id: &str, peers: &[String], round: u64) -> i64 {
    peers.iter().fold(value, |acc, peer_id| {
        acc + derive_pairwise_mask(worker_id, peer_id, round)
    })
}
