//! Ed25519 identity keys and signed unmask shares — **V1 legacy path**.
//!
//! Each worker holds a long-lived Ed25519 *identity* keypair in addition to
//! its per-epoch X25519 *masking* keypair. When a worker (the "dealer")
//! distributes Shamir shares of its X25519 private key, it signs every share
//! package with its identity key. During dropout recovery the aggregator
//! verifies these signatures, so a malicious holder cannot fabricate,
//! tamper with, replay, or re-attribute a share: the signature binds the
//! share to a specific `(round, dealer, holder)` and to the dealer's
//! masking/identity public keys.
//!
//! **Legacy-only — do not use in production.** The V1 transcript in this
//! module binds no adversarial context beyond `(round, dealer, holder)`: it
//! does NOT bind the threshold, task, epoch, shard, genesis, cohort, attempt,
//! or secret kind, so a valid V1 share can be replayed across those
//! dimensions. Production threshold unmasking (ADR 0038, protocol ≥ 6) uses
//! [`super::identity_v2`], whose transcript binds the full
//! `KeyShareContextV2`. This module is retained only for the offline
//! `ThresholdUnmaskCoordinator` test helper and its callers in
//! `fl/tests/test_threshold_unmask.py`; [`generate_identity_keypair`] and
//! [`identity_public_key`] are still shared infrastructure used by V2.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::TryRngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secure_agg::SecureAggError;
use crate::secure_agg::shamir::{KeyShare, SECRET_LEN};

/// Domain-separation tag for share-package signatures.
///
/// V1 legacy tag: unlike `KEY_SHARE_DOMAIN_V2` the transcript it prefixes
/// carries no chain/cohort/threshold context — see the module docs.
const SHARE_DOMAIN: &[u8] = b"flchain-secure-agg-keyshare-v1";

/// An Ed25519 identity keypair (raw bytes for FFI friendliness).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeypair {
    pub signing_key: [u8; 32],
    #[zeroize(skip)]
    pub verifying_key: [u8; 32],
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("signing_key", &"[REDACTED]")
            .field("verifying_key", &self.verifying_key)
            .finish()
    }
}

/// A Shamir key share together with the dealer's signature over its package.
///
/// V1 legacy format: the signature binds only `(round, dealer, holder)` — no
/// task/shard/genesis/cohort/threshold context. Do not use in production; see
/// [`SignedKeyShareV2`](super::SignedKeyShareV2).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SignedKeyShare {
    #[zeroize(skip)]
    pub holder_id: u8,
    pub share: [u8; SECRET_LEN],
    #[zeroize(skip)]
    pub signature: [u8; 64],
}

impl fmt::Debug for SignedKeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedKeyShare")
            .field("holder_id", &self.holder_id)
            .field("share", &"[REDACTED]")
            .field("signature", &self.signature)
            .finish()
    }
}

/// Public description of a dealer (a worker that secret-shared its key).
///
/// V1 legacy shape; the V2 equivalent is
/// [`DealerInfoV2`](super::DealerInfoV2), which also binds the dealer's chain
/// account. Do not use in production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DealerInfo {
    pub worker_id: String,
    pub x25519_public_key: [u8; 32],
    pub identity_public_key: [u8; 32],
}

/// Generate a fresh Ed25519 identity keypair from the OS RNG.
pub fn generate_identity_keypair() -> Result<IdentityKeypair, SecureAggError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| SecureAggError::RngUnavailable)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key().to_bytes();
    Ok(IdentityKeypair {
        signing_key: *seed,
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
///
/// V1 legacy transcript: it deliberately does NOT bind the threshold, task,
/// epoch, shard, genesis hash, cohort hash, attempt, or secret kind — replay
/// across those dimensions is possible. Production uses
/// [`super::key_share_transcript_v2`].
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
///
/// V1 legacy path — no adversarial context binding (see module docs). Do not
/// use in production; use [`super::sign_key_share_v2`].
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
            let msg = Zeroizing::new(share_transcript(
                round,
                dealer,
                share.holder_id,
                &share.bytes,
            ));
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
///
/// V1 legacy path — no adversarial context binding (see module docs). Do not
/// use in production; use [`super::verify_key_share_v2`].
pub fn verify_key_share(
    round: u64,
    dealer: &DealerInfo,
    signed: &SignedKeyShare,
) -> Result<KeyShare, SecureAggError> {
    let verifying_key = VerifyingKey::from_bytes(&dealer.identity_public_key)
        .map_err(|_| SecureAggError::InvalidVerifyingKey(dealer.worker_id.clone()))?;
    let signature = Signature::from_bytes(&signed.signature);
    let msg = Zeroizing::new(share_transcript(
        round,
        dealer,
        signed.holder_id,
        &signed.share,
    ));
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

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    fn dealer_with(idk: &IdentityKeypair) -> DealerInfo {
        DealerInfo {
            worker_id: "worker-a".to_string(),
            x25519_public_key: [9u8; 32],
            identity_public_key: idk.verifying_key,
        }
    }

    #[test]
    fn identity_structs_redact_debug_and_zeroize() {
        assert_zeroize_on_drop::<IdentityKeypair>();
        assert_zeroize_on_drop::<SignedKeyShare>();

        let mut idk = IdentityKeypair {
            signing_key: [0xAB; 32],
            verifying_key: [0xCD; 32],
        };
        let idk_dbg = format!("{idk:?}");
        assert!(idk_dbg.contains("[REDACTED]"));
        assert!(!idk_dbg.contains("171")); // 0xAB == 171
        idk.zeroize();
        assert_eq!(idk.signing_key, [0u8; 32]);
        assert_eq!(idk.verifying_key, [0xCD; 32]);

        let mut share = SignedKeyShare {
            holder_id: 3,
            share: [0xAB; SECRET_LEN],
            signature: [0xEF; 64],
        };
        let share_dbg = format!("{share:?}");
        assert!(share_dbg.contains("[REDACTED]"));
        assert!(!share_dbg.contains("171"));
        share.zeroize();
        assert_eq!(share.share, [0u8; SECRET_LEN]);
        assert_eq!(share.signature, [0xEF; 64]);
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
