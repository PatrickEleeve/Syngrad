//! Version-2 signed secure-aggregation shares.
//!
//! V1 is retained in [`super::identity`] for compatibility with the scalar
//! dropout-recovery API.  V2 binds a share to the complete chain and cohort
//! context used by the online protocol, including the kind of secret being
//! shared.  This prevents replay between attempts, shards, cohorts, chains,
//! dealers, holders, and between pairwise-DH and self-mask secrets.

use std::collections::HashSet;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secure_agg::SecureAggError;
use crate::secure_agg::shamir::{KeyShare, SECRET_LEN, reconstruct_secret};

/// Domain-separation tag for the V2 canonical share transcript.
pub const KEY_SHARE_DOMAIN_V2: &[u8] = b"FLCHAIN-SECURE-AGG-KEYSHARE-V2";

/// The two independently shared secrets used by secure aggregation.
///
/// Explicit, stable discriminants are part of the public V2 transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecretKindV2 {
    PairwiseDhSk = 1,
    SelfMaskSeed = 2,
}

/// Chain, round, and cohort context common to every share for one dealer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyShareContextV2 {
    pub protocol_version: u32,
    pub genesis_hash: [u8; 32],
    pub task_id: u64,
    pub epoch: u32,
    pub shard_index: u16,
    pub chain_round_id: u32,
    pub attempt: u32,
    pub cohort_hash: [u8; 32],
    pub threshold: u8,
}

/// Public identity of the worker dealing a V2 secret share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DealerInfoV2 {
    pub worker_id: String,
    pub account: [u8; 32],
    pub mask_public_key: [u8; 32],
    pub identity_public_key: [u8; 32],
}

/// Public identity of the intended holder of a V2 secret share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderInfoV2 {
    pub worker_id: String,
    pub account: [u8; 32],
    pub holder_id: u8,
}

/// A V2 share, its intended holder, and the dealer's Ed25519 signature.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SignedKeyShareV2 {
    #[zeroize(skip)]
    pub holder: HolderInfoV2,
    pub share: [u8; SECRET_LEN],
    #[zeroize(skip)]
    pub signature: [u8; 64],
}

impl fmt::Debug for SignedKeyShareV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedKeyShareV2")
            .field("holder", &self.holder)
            .field("share", &"[REDACTED]")
            .field("signature", &self.signature)
            .finish()
    }
}

/// Build the canonical V2 transcript signed by a dealer for one share.
///
/// Fields occur exactly in the order documented by this function. Every
/// field is represented as an unsigned big-endian fixed-width value (or its
/// exact byte array), then framed with an unsigned 64-bit big-endian length.
/// The framing makes boundaries unambiguous even for variable-length worker
/// identifiers, while retaining one uniform rule for cross-language codecs.
pub fn key_share_transcript_v2(
    context: &KeyShareContextV2,
    secret_kind: SecretKindV2,
    dealer: &DealerInfoV2,
    holder: &HolderInfoV2,
    share: &[u8; SECRET_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(360 + dealer.worker_id.len() + holder.worker_id.len());
    put_part(&mut out, KEY_SHARE_DOMAIN_V2);
    put_part(&mut out, &context.protocol_version.to_be_bytes());
    put_part(&mut out, &context.genesis_hash);
    put_part(&mut out, &context.task_id.to_be_bytes());
    put_part(&mut out, &context.epoch.to_be_bytes());
    put_part(&mut out, &context.shard_index.to_be_bytes());
    put_part(&mut out, &context.chain_round_id.to_be_bytes());
    put_part(&mut out, &context.attempt.to_be_bytes());
    put_part(&mut out, &context.cohort_hash);
    put_part(&mut out, &[context.threshold]);
    put_part(&mut out, &[secret_kind as u8]);
    put_part(&mut out, dealer.worker_id.as_bytes());
    put_part(&mut out, &dealer.account);
    put_part(&mut out, &dealer.mask_public_key);
    put_part(&mut out, &dealer.identity_public_key);
    put_part(&mut out, holder.worker_id.as_bytes());
    put_part(&mut out, &holder.account);
    put_part(&mut out, &[holder.holder_id]);
    put_part(&mut out, share);
    out
}

/// Sign one V2 share with the dealer's registered identity key.
pub fn sign_key_share_v2(
    signing_key: &[u8; 32],
    context: &KeyShareContextV2,
    secret_kind: SecretKindV2,
    dealer: &DealerInfoV2,
    holder: &HolderInfoV2,
    share: &[u8; SECRET_LEN],
) -> Result<[u8; 64], SecureAggError> {
    validate_context_and_holder(context, holder)?;
    let key = SigningKey::from_bytes(signing_key);
    if key.verifying_key().to_bytes() != dealer.identity_public_key {
        return Err(SecureAggError::InvalidVerifyingKey(
            dealer.worker_id.clone(),
        ));
    }
    let transcript = Zeroizing::new(key_share_transcript_v2(
        context,
        secret_kind,
        dealer,
        holder,
        share,
    ));
    Ok(key.sign(&transcript).to_bytes())
}

/// Verify one V2 share against the dealer's registered identity key.
pub fn verify_key_share_v2(
    context: &KeyShareContextV2,
    secret_kind: SecretKindV2,
    dealer: &DealerInfoV2,
    holder: &HolderInfoV2,
    share: &[u8; SECRET_LEN],
    signature: &[u8; 64],
) -> Result<(), SecureAggError> {
    validate_context_and_holder(context, holder)?;
    let verifying_key = VerifyingKey::from_bytes(&dealer.identity_public_key)
        .map_err(|_| SecureAggError::InvalidVerifyingKey(dealer.worker_id.clone()))?;
    let transcript = Zeroizing::new(key_share_transcript_v2(
        context,
        secret_kind,
        dealer,
        holder,
        share,
    ));
    verifying_key
        .verify_strict(&transcript, &Signature::from_bytes(signature))
        .map_err(|_| SecureAggError::InvalidShareSignature(holder.holder_id))
}

/// Verify and reconstruct one dealer's generic 32-byte V2 threshold secret.
///
/// Every provided share is signature-verified, deduplicated by `holder_id`,
/// and checked for polynomial consistency (including shares beyond
/// `context.threshold`). This intentionally does not interpret the
/// reconstructed bytes. Callers must additionally check that a `PairwiseDhSk`
/// secret corresponds to the dealer's registered masking public key. A
/// `SelfMaskSeed` has no X25519 public-key relationship to validate.
pub fn reconstruct_threshold_secret_v2(
    context: &KeyShareContextV2,
    secret_kind: SecretKindV2,
    dealer: &DealerInfoV2,
    signed_shares: &[SignedKeyShareV2],
) -> Result<[u8; SECRET_LEN], SecureAggError> {
    if context.threshold == 0 {
        return Err(SecureAggError::InvalidThreshold);
    }

    let mut seen = HashSet::with_capacity(signed_shares.len());
    let mut shares = Vec::with_capacity(signed_shares.len());
    for signed in signed_shares {
        verify_key_share_v2(
            context,
            secret_kind,
            dealer,
            &signed.holder,
            &signed.share,
            &signed.signature,
        )?;
        if !seen.insert(signed.holder.holder_id) {
            return Err(SecureAggError::DuplicateHolderId(signed.holder.holder_id));
        }
        shares.push(KeyShare {
            holder_id: signed.holder.holder_id,
            bytes: signed.share,
        });
    }

    if shares.len() < usize::from(context.threshold) {
        return Err(SecureAggError::InsufficientShares {
            got: shares.len(),
            required: usize::from(context.threshold),
        });
    }
    reconstruct_secret(context.threshold, &shares)
}

fn validate_context_and_holder(
    context: &KeyShareContextV2,
    holder: &HolderInfoV2,
) -> Result<(), SecureAggError> {
    if context.threshold == 0 {
        return Err(SecureAggError::InvalidThreshold);
    }
    if holder.holder_id == 0 {
        return Err(SecureAggError::InvalidHolderId);
    }
    Ok(())
}

fn put_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u64).to_be_bytes());
    out.extend_from_slice(part);
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::secure_agg::shamir::split_secret;

    fn fixture() -> (
        [u8; 32],
        KeyShareContextV2,
        DealerInfoV2,
        HolderInfoV2,
        [u8; 32],
    ) {
        let signing_key = [7u8; 32];
        let identity_public_key = SigningKey::from_bytes(&signing_key)
            .verifying_key()
            .to_bytes();
        (
            signing_key,
            KeyShareContextV2 {
                protocol_version: 6,
                genesis_hash: [1u8; 32],
                task_id: 0x0102_0304_0506_0708,
                epoch: 0x1112_1314,
                shard_index: 0x2122,
                chain_round_id: 0x3132_3334,
                attempt: 0x4142_4344,
                cohort_hash: [2u8; 32],
                threshold: 2,
            },
            DealerInfoV2 {
                worker_id: "dealer-alpha".to_string(),
                account: [3u8; 32],
                mask_public_key: [4u8; 32],
                identity_public_key,
            },
            HolderInfoV2 {
                worker_id: "holder-beta".to_string(),
                account: [5u8; 32],
                holder_id: 9,
            },
            [6u8; 32],
        )
    }

    fn assert_signature_rejected(
        context: &KeyShareContextV2,
        kind: SecretKindV2,
        dealer: &DealerInfoV2,
        holder: &HolderInfoV2,
        share: &[u8; 32],
        signature: &[u8; 64],
    ) {
        assert!(matches!(
            verify_key_share_v2(context, kind, dealer, holder, share, signature),
            Err(SecureAggError::InvalidShareSignature(_))
        ));
    }

    #[test]
    fn transcript_is_deterministic_and_domain_separated() {
        let (_, context, dealer, holder, share) = fixture();
        let transcript = key_share_transcript_v2(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
        );
        assert_eq!(
            transcript,
            key_share_transcript_v2(
                &context,
                SecretKindV2::PairwiseDhSk,
                &dealer,
                &holder,
                &share,
            )
        );
        assert_eq!(
            &transcript[8..8 + KEY_SHARE_DOMAIN_V2.len()],
            KEY_SHARE_DOMAIN_V2
        );
        // Golden digest pins every byte of the canonical cross-language form.
        assert_eq!(
            Sha256::digest(&transcript).as_slice(),
            &[
                248, 254, 141, 250, 28, 144, 1, 7, 11, 106, 187, 198, 95, 41, 192, 71, 195, 79, 24,
                60, 211, 67, 87, 124, 99, 84, 218, 186, 198, 248, 255, 149,
            ]
        );
    }

    #[test]
    fn signature_binds_every_v2_field_and_secret_kind() {
        let (signing_key, context, dealer, holder, share) = fixture();
        let signature = sign_key_share_v2(
            &signing_key,
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
        )
        .unwrap();
        verify_key_share_v2(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        )
        .unwrap();

        let mut changed_context = context;
        changed_context.protocol_version ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.genesis_hash[0] ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.task_id ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.epoch ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.shard_index ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.chain_round_id ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.attempt ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.cohort_hash[0] ^= 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );
        changed_context = context;
        changed_context.threshold += 1;
        assert_signature_rejected(
            &changed_context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &share,
            &signature,
        );

        // A signature for a pairwise-DH secret cannot be replayed as a
        // self-mask seed, even when every other byte is unchanged.
        assert_signature_rejected(
            &context,
            SecretKindV2::SelfMaskSeed,
            &dealer,
            &holder,
            &share,
            &signature,
        );

        let mut changed_dealer = dealer.clone();
        changed_dealer.worker_id.push('x');
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &changed_dealer,
            &holder,
            &share,
            &signature,
        );
        changed_dealer = dealer.clone();
        changed_dealer.account[0] ^= 1;
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &changed_dealer,
            &holder,
            &share,
            &signature,
        );
        changed_dealer = dealer.clone();
        changed_dealer.mask_public_key[0] ^= 1;
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &changed_dealer,
            &holder,
            &share,
            &signature,
        );
        changed_dealer = dealer.clone();
        changed_dealer.identity_public_key = SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &changed_dealer,
            &holder,
            &share,
            &signature,
        );

        let mut changed_holder = holder.clone();
        changed_holder.worker_id.push('x');
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &changed_holder,
            &share,
            &signature,
        );
        changed_holder = holder.clone();
        changed_holder.account[0] ^= 1;
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &changed_holder,
            &share,
            &signature,
        );
        changed_holder = holder.clone();
        changed_holder.holder_id += 1;
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &changed_holder,
            &share,
            &signature,
        );

        let mut changed_share = share;
        changed_share[0] ^= 1;
        assert_signature_rejected(
            &context,
            SecretKindV2::PairwiseDhSk,
            &dealer,
            &holder,
            &changed_share,
            &signature,
        );
    }

    #[test]
    fn reconstruct_verifies_deduplicates_and_applies_threshold() {
        let (signing_key, context, dealer, holder, _) = fixture();
        let secret = [42u8; 32];
        let shares = split_secret(&secret, context.threshold, &[9, 10, 11]).unwrap();
        let signed: Vec<SignedKeyShareV2> = shares
            .iter()
            .enumerate()
            .map(|(index, share)| {
                let mut target = holder.clone();
                target.worker_id = format!("holder-{index}");
                target.account[0] = index as u8;
                target.holder_id = share.holder_id;
                let signature = sign_key_share_v2(
                    &signing_key,
                    &context,
                    SecretKindV2::SelfMaskSeed,
                    &dealer,
                    &target,
                    &share.bytes,
                )
                .unwrap();
                SignedKeyShareV2 {
                    holder: target,
                    share: share.bytes,
                    signature,
                }
            })
            .collect();

        assert_eq!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &signed[..2],
            )
            .unwrap(),
            secret
        );
        assert!(matches!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &signed[..1],
            ),
            Err(SecureAggError::InsufficientShares { .. })
        ));

        let duplicated = vec![signed[0].clone(), signed[0].clone()];
        assert!(matches!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &duplicated,
            ),
            Err(SecureAggError::DuplicateHolderId(9))
        ));

        let mut tampered = signed[..2].to_vec();
        tampered[0].share[0] ^= 1;
        assert!(matches!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &tampered,
            ),
            Err(SecureAggError::InvalidShareSignature(9))
        ));

        // All 3 valid shares pass polynomial consistency and reconstruct.
        assert_eq!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &signed,
            )
            .unwrap(),
            secret
        );

        // If a malicious dealer signs a 3rd share that does not lie on the
        // degree-(threshold - 1) polynomial determined by the first 2 shares,
        // reconstruction rejects it as inconsistent.
        let mut inconsistent = signed.clone();
        inconsistent[2].share[0] ^= 0x55;
        inconsistent[2].signature = sign_key_share_v2(
            &signing_key,
            &context,
            SecretKindV2::SelfMaskSeed,
            &dealer,
            &inconsistent[2].holder,
            &inconsistent[2].share,
        )
        .unwrap();
        assert_eq!(
            reconstruct_threshold_secret_v2(
                &context,
                SecretKindV2::SelfMaskSeed,
                &dealer,
                &inconsistent,
            ),
            Err(SecureAggError::InconsistentShare(11))
        );
    }

    #[test]
    fn signed_key_share_v2_redacts_debug_and_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SignedKeyShareV2>();

        let (_, _, _, holder, _) = fixture();
        let mut share = SignedKeyShareV2 {
            holder,
            share: [0xAB; SECRET_LEN],
            signature: [0xCD; 64],
        };
        let dbg = format!("{share:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171")); // 0xAB == 171
        share.zeroize();
        assert_eq!(share.share, [0u8; SECRET_LEN]);
        assert_eq!(share.signature, [0xCD; 64]);
    }
}
