use std::collections::HashMap;

use hkdf::Hkdf;
use rand::TryRngCore;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const DEFAULT_MASK_BYTES: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhKeypair {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecureAggError {
    #[error("mask_bytes must be between 1 and 8")]
    InvalidMaskBytes,
    #[error("participant pair must contain two distinct non-empty worker ids")]
    InvalidParticipantPair,
    #[error("missing private key for worker {0}")]
    MissingPrivateKey(String),
    #[error("missing public key for peer {0}")]
    MissingPeerKey(String),
    #[error("private key does not match public key for worker {0}")]
    KeyMismatch(String),
    #[error("insufficient active participants: got {active}, need at least {required}")]
    InsufficientParticipants { active: usize, required: usize },
    #[error("masked value overflowed signed 64-bit range")]
    MaskOverflow,
    #[error("threshold must be at least 1")]
    InvalidThreshold,
    #[error("insufficient key shares: got {got}, need at least {required}")]
    InsufficientShares { got: usize, required: usize },
    #[error("holder id must be non-zero")]
    InvalidHolderId,
    #[error("duplicate holder id {0}")]
    DuplicateHolderId(u8),
    #[error("operating system RNG is unavailable")]
    RngUnavailable,
    #[error("invalid ed25519 verifying key for worker {0}")]
    InvalidVerifyingKey(String),
    #[error("invalid ed25519 signature on share from holder {0}")]
    InvalidShareSignature(u8),
    #[error("reconstructed key does not match registered public key for worker {0}")]
    ReconstructionMismatch(String),
    #[error("no surviving holders submitted shares for dropped worker {0}")]
    NoSharesForDropped(String),
}

pub fn generate_dh_keypair() -> DhKeypair {
    let mut private_key = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut private_key)
        .expect("os rng is available");
    let public_key = public_key_from_private(&private_key);
    DhKeypair {
        private_key,
        public_key,
    }
}

pub fn public_key_from_private(private_key: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private_key);
    PublicKey::from(&secret).to_bytes()
}

pub fn derive_pairwise_mask(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
    round: u64,
    mask_bytes: usize,
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }

    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared_secret = secret.diffie_hellman(&peer);

    expand_mask(shared_secret.as_bytes(), round, mask_bytes, &[])
}

pub fn derive_pairwise_mask_with_context(
    private_key: &[u8; 32],
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
    round: u64,
    mask_bytes: usize,
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if own_worker_id.is_empty() || peer_worker_id.is_empty() || own_worker_id == peer_worker_id {
        return Err(SecureAggError::InvalidParticipantPair);
    }
    if public_key_from_private(private_key) != *own_public_key {
        return Err(SecureAggError::KeyMismatch(own_worker_id.to_string()));
    }

    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared_secret = secret.diffie_hellman(&peer);
    let transcript = pair_context_transcript(
        own_worker_id,
        own_public_key,
        peer_worker_id,
        peer_public_key,
    );
    expand_mask(shared_secret.as_bytes(), round, mask_bytes, &transcript)
}

pub fn mask_scalar(
    value: i64,
    worker_id: &str,
    private_key: &[u8; 32],
    own_public_key: &[u8; 32],
    peer_keys: &HashMap<String, [u8; 32]>,
    round: u64,
) -> Result<i64, SecureAggError> {
    let mut masked = i128::from(value);

    for (peer_id, peer_public_key) in peer_keys {
        let mask = i128::from(derive_pairwise_mask_with_context(
            private_key,
            worker_id,
            own_public_key,
            peer_id,
            peer_public_key,
            round,
            DEFAULT_MASK_BYTES,
        )?);
        if worker_id < peer_id.as_str() {
            masked += mask;
        } else {
            masked -= mask;
        }
    }

    i64::try_from(masked).map_err(|_| SecureAggError::MaskOverflow)
}

fn expand_mask(
    shared_secret: &[u8; 32],
    round: u64,
    mask_bytes: usize,
    context: &[u8],
) -> Result<u64, SecureAggError> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"flchain-secure-agg-mask-v1"), shared_secret);
    let mut info = b"flchain-mask-v2".to_vec();
    put_part(&mut info, &round.to_be_bytes());
    put_part(&mut info, &(mask_bytes as u64).to_be_bytes());
    put_part(&mut info, context);
    let mut truncated = [0u8; 8];
    let mut derived = [0u8; 8];
    hkdf.expand(&info, &mut derived[..mask_bytes])
        .map_err(|_| SecureAggError::InvalidMaskBytes)?;
    truncated[(8 - mask_bytes)..].copy_from_slice(&derived[..mask_bytes]);

    Ok(u64::from_be_bytes(truncated))
}

fn pair_context_transcript(
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    if own_worker_id < peer_worker_id {
        put_part(&mut out, own_worker_id.as_bytes());
        put_part(&mut out, own_public_key);
        put_part(&mut out, peer_worker_id.as_bytes());
        put_part(&mut out, peer_public_key);
    } else {
        put_part(&mut out, peer_worker_id.as_bytes());
        put_part(&mut out, peer_public_key);
        put_part(&mut out, own_worker_id.as_bytes());
        put_part(&mut out, own_public_key);
    }
    out
}

fn put_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u64).to_be_bytes());
    out.extend_from_slice(part);
}
