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
    #[error("missing private key for worker {0}")]
    MissingPrivateKey(String),
    #[error("missing public key for peer {0}")]
    MissingPeerKey(String),
    #[error("masked value overflowed signed 64-bit range")]
    MaskOverflow,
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

    let hkdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let info = round.to_be_bytes();
    let mut truncated = [0u8; 8];
    let mut derived = [0u8; 8];
    hkdf.expand(&info, &mut derived[..mask_bytes])
        .map_err(|_| SecureAggError::InvalidMaskBytes)?;
    truncated[(8 - mask_bytes)..].copy_from_slice(&derived[..mask_bytes]);

    Ok(u64::from_be_bytes(truncated))
}

pub fn mask_scalar(
    value: i64,
    worker_id: &str,
    private_key: &[u8; 32],
    peer_keys: &HashMap<String, [u8; 32]>,
    round: u64,
) -> Result<i64, SecureAggError> {
    let mut masked = i128::from(value);

    for (peer_id, peer_public_key) in peer_keys {
        let mask = i128::from(derive_pairwise_mask(
            private_key,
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
