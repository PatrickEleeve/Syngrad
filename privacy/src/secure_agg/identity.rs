//! Ed25519 identity keys and signed unmask shares.
//!
//! Each worker holds a long-lived Ed25519 *identity* keypair in addition to
//! its per-epoch X25519 *masking* keypair. When a worker (the "dealer")
//! distributes Shamir shares of its X25519 private key, it signs every share
//! package with its identity key. During dropout recovery the aggregator
//! verifies these signatures, so a malicious holder cannot fabricate,
//! tamper with, replay, or re-attribute a share: the signature binds the
//! share to a specific `(round, dealer, holder)` and to the dealer's
//! masking/identity public keys.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::TryRngCore;

use crate::secure_agg::SecureAggError;
use crate::secure_agg::shamir::{KeyShare, SECRET_LEN};

/// Domain-separation tag for share-package signatures.
const SHARE_DOMAIN: &[u8] = b"flchain-secure-agg-keyshare-v1";

/// An Ed25519 identity keypair (raw bytes for FFI friendliness).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityKeypair {
    pub signing_key: [u8; 32],
    pub verifying_key: [u8; 32],
}

/// A Shamir key share together with the dealer's signature over its package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedKeyShare {
    pub holder_id: u8,
    pub share: [u8; SECRET_LEN],
    pub signature: [u8; 64],
}

/// Public description of a dealer (a worker that secret-shared its key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DealerInfo {
    pub worker_id: String,
    pub x25519_public_key: [u8; 32],
    pub identity_public_key: [u8; 32],
}

/// Generate a fresh Ed25519 identity keypair from the OS RNG.
pub fn generate_identity_keypair() -> Result<IdentityKeypair, SecureAggError> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| SecureAggError::RngUnavailable)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key().to_bytes();
    Ok(IdentityKeypair {
        signing_key: seed,
        verifying_key,
    })
}

/// Recover the public verifying key bytes for an identity signing key.
pub fn identity_public_key(signing_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(signing_key)
        .verifying_key()
        .to_bytes()
}

/// Canonical, length-prefixed transcript that a dealer signs for one share.
///
/// Binding all of these fields prevents a share from being replayed across
/// rounds, re-attributed to a different holder, or claimed for a different
/// dealer or masking key.
fn share_transcript(
    round: u64,
    dealer: &DealerInfo,
    holder_id: u8,
    share: &[u8; SECRET_LEN],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_part(&mut out, SHARE_DOMAIN);
    put_part(&mut out, &round.to_be_bytes());
    put_part(&mut out, dealer.worker_id.as_bytes());
    put_part(&mut out, &dealer.x25519_public_key);
    put_part(&mut out, &dealer.identity_public_key);
    put_part(&mut out, &[holder_id]);
    put_part(&mut out, share);
    out
}

/// Sign every share in `shares` for the given `round` and dealer, returning
/// the signed packages ready for distribution to holders.
pub fn sign_key_shares(
    signing_key: &[u8; 32],
    round: u64,
    dealer: &DealerInfo,
    shares: &[KeyShare],
) -> Result<Vec<SignedKeyShare>, SecureAggError> {
    // The signing key must correspond to the dealer's advertised identity key.
    if identity_public_key(signing_key) != dealer.identity_public_key {
        return Err(SecureAggError::InvalidVerifyingKey(
            dealer.worker_id.clone(),
        ));
    }
    let key = SigningKey::from_bytes(signing_key);
    Ok(shares
        .iter()
        .map(|share| {
            let msg = share_transcript(round, dealer, share.holder_id, &share.bytes);
            let signature = key.sign(&msg);
            SignedKeyShare {
                holder_id: share.holder_id,
                share: share.bytes,
                signature: signature.to_bytes(),
            }
        })
        .collect())
}

/// Verify a single signed share against the dealer's identity public key.
pub fn verify_key_share(
    round: u64,
    dealer: &DealerInfo,
    signed: &SignedKeyShare,
) -> Result<KeyShare, SecureAggError> {
    let verifying_key = VerifyingKey::from_bytes(&dealer.identity_public_key)
        .map_err(|_| SecureAggError::InvalidVerifyingKey(dealer.worker_id.clone()))?;
    let signature = Signature::from_bytes(&signed.signature);
    let msg = share_transcript(round, dealer, signed.holder_id, &signed.share);
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| SecureAggError::InvalidShareSignature(signed.holder_id))?;
    Ok(KeyShare {
        holder_id: signed.holder_id,
        bytes: signed.share,
    })
}

fn put_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u64).to_be_bytes());
    out.extend_from_slice(part);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_agg::shamir::split_secret;

    fn dealer_with(idk: &IdentityKeypair) -> DealerInfo {
        DealerInfo {
            worker_id: "worker-a".to_string(),
            x25519_public_key: [9u8; 32],
            identity_public_key: idk.verifying_key,
        }
    }

    #[test]
    fn signed_shares_verify() {
        let idk = generate_identity_keypair().unwrap();
        let dealer = dealer_with(&idk);
        let shares = split_secret(&[3u8; SECRET_LEN], 2, &[1u8, 2, 3]).unwrap();
        let signed = sign_key_shares(&idk.signing_key, 7, &dealer, &shares).unwrap();
        for s in &signed {
            let recovered = verify_key_share(7, &dealer, s).unwrap();
            assert_eq!(recovered.holder_id, s.holder_id);
            assert_eq!(recovered.bytes, s.share);
        }
    }

    #[test]
    fn tampered_share_is_rejected() {
        let idk = generate_identity_keypair().unwrap();
        let dealer = dealer_with(&idk);
        let shares = split_secret(&[3u8; SECRET_LEN], 2, &[1u8, 2]).unwrap();
        let mut signed = sign_key_shares(&idk.signing_key, 1, &dealer, &shares).unwrap();
        signed[0].share[0] ^= 0xff;
        assert!(matches!(
            verify_key_share(1, &dealer, &signed[0]).unwrap_err(),
            SecureAggError::InvalidShareSignature(_)
        ));
    }

    #[test]
    fn wrong_round_is_rejected() {
        let idk = generate_identity_keypair().unwrap();
        let dealer = dealer_with(&idk);
        let shares = split_secret(&[3u8; SECRET_LEN], 2, &[1u8, 2]).unwrap();
        let signed = sign_key_shares(&idk.signing_key, 1, &dealer, &shares).unwrap();
        assert!(matches!(
            verify_key_share(2, &dealer, &signed[0]).unwrap_err(),
            SecureAggError::InvalidShareSignature(_)
        ));
    }

    #[test]
    fn foreign_signer_is_rejected() {
        let idk = generate_identity_keypair().unwrap();
        let attacker = generate_identity_keypair().unwrap();
        let dealer = dealer_with(&idk);
        let shares = split_secret(&[3u8; SECRET_LEN], 2, &[1u8, 2]).unwrap();
        // Attacker signs shares but advertises the honest dealer's identity key.
        let forged = sign_key_shares(&attacker.signing_key, 1, &dealer, &shares);
        // Signing aborts because the signing key does not match the dealer id.
        assert!(matches!(
            forged.unwrap_err(),
            SecureAggError::InvalidVerifyingKey(_)
        ));
    }
}
