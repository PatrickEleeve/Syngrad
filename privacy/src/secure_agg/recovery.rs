//! Threshold dropout recovery for secure aggregation — **V1 legacy path**.
//!
//! When a worker drops after publishing its masked value's pairwise masks
//! still pollute the survivor sum. This module reconstructs a dropped
//! worker's ephemeral X25519 private key from `threshold`-of-`n`
//! Shamir shares — each verified against the dealer's Ed25519 identity
//! signature — and then recomputes and cancels the residual pairwise masks
//! the dropped worker shared with every survivor.
//!
//! **Legacy-only — do not use in production.** Every share here is verified
//! with the V1 [`verify_key_share`] transcript, which binds no
//! threshold/task/shard/genesis/cohort/attempt context (see
//! `secure_agg::identity`). Production dropout recovery (ADR 0038) uses the
//! V2 path (`reconstruct_threshold_secret_v2` + `derive_pairwise_mask_stream`)
//! driven by `flchain_fl.threshold_unmask`; this module only serves the
//! offline `ThresholdUnmaskCoordinator` test helper.
//!
//! Verification chain (defends against malicious shares):
//!   1. Every submitted share carries the dealer's signature, checked in
//!      [`verify_key_share`]; forged/tampered/replayed shares are dropped.
//!   2. At least `threshold` distinct valid shares must remain.
//!   3. The reconstructed private key must regenerate the dealer's
//!      registered X25519 public key, otherwise recovery aborts. This
//!      catches any surviving-but-corrupt share set that slipped through.

use std::collections::{HashMap, HashSet};

use zeroize::Zeroizing;

use crate::secure_agg::identity::{DealerInfo, SignedKeyShare, verify_key_share};
use crate::secure_agg::masking::{
    DEFAULT_MASK_MODULUS_BITS, SecureAggError, center_lift, derive_pairwise_mask_with_context,
    mask_bytes_for_modulus, public_key_from_private,
};
use crate::secure_agg::shamir::reconstruct_secret;

/// Reconstruct a dropped worker's X25519 private key from signed shares.
///
/// Only signature-valid shares are used; forged/tampered/replayed shares are
/// SKIPPED rather than aborting the whole round (a single bad share must not
/// prevent recovery while enough valid shares remain). If at least `threshold`
/// valid shares are present and the reconstructed key matches
/// `dealer.x25519_public_key`, the 32-byte private key is returned.
pub fn reconstruct_dropped_key(
    round: u64,
    dealer: &DealerInfo,
    threshold: u8,
    submitted: &[SignedKeyShare],
) -> Result<[u8; 32], SecureAggError> {
    // 1. Verify signatures and drop duplicates by holder id.
    let mut valid = Vec::with_capacity(submitted.len());
    let mut seen = Vec::with_capacity(submitted.len());
    for signed in submitted {
        // Skip forged/tampered/replayed shares; a single invalid share must
        // not abort recovery for every holder as long as enough valid shares
        // remain to cross the threshold below.
        let Ok(share) = verify_key_share(round, dealer, signed) else {
            continue;
        };
        if seen.contains(&share.holder_id) {
            continue;
        }
        seen.push(share.holder_id);
        valid.push(share);
    }

    // 2. Threshold check.
    if valid.len() < threshold as usize {
        return Err(SecureAggError::InsufficientShares {
            got: valid.len(),
            required: threshold as usize,
        });
    }

    // 3. Reconstruct and verify against the registered public key.
    let secret = Zeroizing::new(reconstruct_secret(threshold, &valid)?);
    if public_key_from_private(&secret) != dealer.x25519_public_key {
        return Err(SecureAggError::ReconstructionMismatch(
            dealer.worker_id.clone(),
        ));
    }
    Ok(*secret)
}

/// Compute the residual mask that a dropped worker contributed against the
/// surviving participants, which must be subtracted from the survivor sum.
///
/// For each survivor `P`, the uncancelled term in the survivor sum is the
/// term `P` added for the pair `(P, dropped)`, namely
/// `sign(P, dropped) * mask_{P,dropped}` where `sign(a, b) = +1` iff
/// `a < b`. Because the DH mask is symmetric we recompute it from the
/// reconstructed dropped-worker key.
pub fn dropped_worker_residual(
    round: u64,
    dealer: &DealerInfo,
    dropped_private_key: &[u8; 32],
    survivor_public_keys: &HashMap<String, [u8; 32]>,
) -> Result<u64, SecureAggError> {
    dropped_worker_residual_mod(
        round,
        dealer,
        dropped_private_key,
        survivor_public_keys,
        DEFAULT_MASK_MODULUS_BITS,
    )
}

/// Recompute, over the output group `Z_{2^mask_modulus_bits}`, the residual
/// pairwise-mask term a dropped worker contributed to the survivor sum.
///
/// For each survivor `P` the survivor sum still contains `P`'s term for the
/// `(P, dropped)` pair, `sign(P, dropped) * mask_{P,dropped}` (with
/// `sign(a,b) = +1` iff `a < b`). The returned value is that residual in the
/// wrapping `2^k` group and must be SUBTRACTED (mod `2^k`) from the survivor
/// sum to cancel it.
pub fn dropped_worker_residual_mod(
    round: u64,
    dealer: &DealerInfo,
    dropped_private_key: &[u8; 32],
    survivor_public_keys: &HashMap<String, [u8; 32]>,
    mask_modulus_bits: u32,
) -> Result<u64, SecureAggError> {
    if mask_modulus_bits == 0 || mask_modulus_bits > 64 {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if survivor_public_keys.is_empty() {
        return Err(SecureAggError::NoSharesForDropped(dealer.worker_id.clone()));
    }
    let mask_bytes = mask_bytes_for_modulus(mask_modulus_bits);
    let mut residual: u64 = 0;
    for (survivor_id, survivor_pk) in survivor_public_keys {
        // A survivor is never its own peer.
        if survivor_id == &dealer.worker_id {
            continue;
        }
        let mask = derive_pairwise_mask_with_context(
            dropped_private_key,
            &dealer.worker_id,
            &dealer.x25519_public_key,
            survivor_id,
            survivor_pk,
            round,
            mask_bytes,
        )?;
        // sign(survivor, dropped): +1 if survivor_id < dropped worker id.
        if survivor_id.as_str() < dealer.worker_id.as_str() {
            residual = residual.wrapping_add(mask);
        } else {
            residual = residual.wrapping_sub(mask);
        }
    }
    Ok(residual)
}

/// A dropped worker plus the signed shares the survivors submitted for it.
pub struct DroppedWorker {
    pub dealer: DealerInfo,
    pub threshold: u8,
    pub submitted_shares: Vec<SignedKeyShare>,
}

/// Recover the true aggregate of all (survivor + dropped) cleartext values
/// given only the survivors' masked values and verified key shares for each
/// dropped worker.
///
/// `survivor_masked_values` are the masked scalars the survivors submitted.
/// `survivor_public_keys` are the X25519 public keys of every survivor.
/// `dropped` lists each dropped worker with the shares collected for it.
pub fn recover_aggregate(
    round: u64,
    survivor_masked_values: &HashMap<String, i64>,
    survivor_public_keys: &HashMap<String, [u8; 32]>,
    dropped: &[DroppedWorker],
) -> Result<i64, SecureAggError> {
    recover_aggregate_mod(
        round,
        survivor_masked_values,
        survivor_public_keys,
        dropped,
        DEFAULT_MASK_MODULUS_BITS,
    )
}

/// Recover the true survivor aggregate over the output group
/// `Z_{2^mask_modulus_bits}`, cancelling every dropped worker's residual
/// pairwise masks in the SAME modular space and centered-lifting the result.
///
/// The caller-described participant set must be self-consistent:
/// `survivor_masked_values` and `survivor_public_keys` must cover exactly the
/// same worker ids, no dropped dealer may appear in the survivor maps, and no
/// dealer may be listed in `dropped` twice. A mis-specified set returns
/// [`SecureAggError::InvalidParticipantSet`] instead of silently producing a
/// wrong aggregate.
pub fn recover_aggregate_mod(
    round: u64,
    survivor_masked_values: &HashMap<String, i64>,
    survivor_public_keys: &HashMap<String, [u8; 32]>,
    dropped: &[DroppedWorker],
    mask_modulus_bits: u32,
) -> Result<i64, SecureAggError> {
    if mask_modulus_bits == 0 || mask_modulus_bits > 64 {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    // Input-contract checks: a masked value without its public key (or vice
    // versa) would either be summed without unmasking or skipped silently,
    // and a worker counted as both survivor and dropped — or a dropped dealer
    // listed twice — would corrupt the residual cancellation.
    if survivor_masked_values.len() != survivor_public_keys.len()
        || !survivor_masked_values
            .keys()
            .all(|id| survivor_public_keys.contains_key(id))
    {
        return Err(SecureAggError::InvalidParticipantSet(
            "survivor masked values and public keys cover different worker ids",
        ));
    }
    let mut dropped_ids = HashSet::with_capacity(dropped.len());
    for worker in dropped {
        let dealer_id = &worker.dealer.worker_id;
        if survivor_masked_values.contains_key(dealer_id)
            || survivor_public_keys.contains_key(dealer_id)
        {
            return Err(SecureAggError::InvalidParticipantSet(
                "dropped worker also appears in the survivor set",
            ));
        }
        if !dropped_ids.insert(dealer_id.as_str()) {
            return Err(SecureAggError::InvalidParticipantSet(
                "duplicate dropped worker entry",
            ));
        }
    }
    let mut total: u64 = survivor_masked_values
        .values()
        .fold(0u64, |acc, v| acc.wrapping_add(*v as u64));

    for worker in dropped {
        let key = Zeroizing::new(reconstruct_dropped_key(
            round,
            &worker.dealer,
            worker.threshold,
            &worker.submitted_shares,
        )?);
        let residual = dropped_worker_residual_mod(
            round,
            &worker.dealer,
            &key,
            survivor_public_keys,
            mask_modulus_bits,
        )?;
        total = total.wrapping_sub(residual);
    }

    Ok(center_lift(total, mask_modulus_bits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_agg::identity::{generate_identity_keypair, sign_key_shares};
    use crate::secure_agg::masking::{generate_dh_keypair, mask_scalar};
    use crate::secure_agg::shamir::split_secret;
    use crate::secure_agg::threshold::minimum_threshold;

    struct Participant {
        id: String,
        holder_id: u8,
        dh_private: [u8; 32],
        dh_public: [u8; 32],
        identity_signing: [u8; 32],
        identity_public: [u8; 32],
    }

    fn make_participant(id: &str, holder_id: u8) -> Participant {
        let dh = generate_dh_keypair().expect("os rng");
        let idk = generate_identity_keypair().unwrap();
        Participant {
            id: id.to_string(),
            holder_id,
            dh_private: dh.private_key,
            dh_public: dh.public_key,
            identity_signing: idk.signing_key,
            identity_public: idk.verifying_key,
        }
    }

    fn dealer_of(p: &Participant) -> DealerInfo {
        DealerInfo {
            worker_id: p.id.clone(),
            x25519_public_key: p.dh_public,
            identity_public_key: p.identity_public,
        }
    }

    /// Build a full round: everyone masks `value_i`, one worker drops, and the
    /// survivors submit signed shares of the dropped worker's key.
    fn round_with_dropout(values: &[(&str, i64)], dropped_index: usize) -> (i64, i64) {
        let round = 42u64;
        let participants: Vec<Participant> = values
            .iter()
            .enumerate()
            .map(|(i, (id, _))| make_participant(id, (i + 1) as u8))
            .collect();
        let n = participants.len();
        let threshold = minimum_threshold(n) as u8;

        let all_public: HashMap<String, [u8; 32]> = participants
            .iter()
            .map(|p| (p.id.clone(), p.dh_public))
            .collect();

        // A worker that drops during masking never contributes its value, so
        // the recoverable aggregate is the sum over survivors only.
        let expected: i64 = values
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != dropped_index)
            .map(|(_, (_, v))| *v)
            .sum();

        // Each participant masks its value against all peers.
        let mut masked: HashMap<String, i64> = HashMap::new();
        for (p, (_, value)) in participants.iter().zip(values.iter()) {
            let peers: HashMap<String, [u8; 32]> = all_public
                .iter()
                .filter(|(id, _)| id.as_str() != p.id)
                .map(|(id, pk)| (id.clone(), *pk))
                .collect();
            let m = mask_scalar(*value, &p.id, &p.dh_private, &p.dh_public, &peers, round).unwrap();
            masked.insert(p.id.clone(), m);
        }

        // Drop one worker: remove its masked value.
        let dropped = &participants[dropped_index];
        masked.remove(&dropped.id);

        // Survivors' public keys.
        let survivor_public: HashMap<String, [u8; 32]> = participants
            .iter()
            .filter(|p| p.id != dropped.id)
            .map(|p| (p.id.clone(), p.dh_public))
            .collect();

        // Dropped worker secret-shares its DH private key to all holders.
        let holder_ids: Vec<u8> = participants
            .iter()
            .filter(|p| p.id != dropped.id)
            .map(|p| p.holder_id)
            .collect();
        let dealer = dealer_of(dropped);
        let shares = split_secret(&dropped.dh_private, threshold, &holder_ids).unwrap();
        let signed = sign_key_shares(&dropped.identity_signing, round, &dealer, &shares).unwrap();

        let dropped_worker = DroppedWorker {
            dealer,
            threshold,
            submitted_shares: signed,
        };
        let recovered =
            recover_aggregate(round, &masked, &survivor_public, &[dropped_worker]).unwrap();
        (recovered, expected)
    }

    #[test]
    fn recovers_aggregate_after_single_dropout() {
        let (recovered, expected) =
            round_with_dropout(&[("a", 100), ("b", 200), ("c", 300), ("d", 400)], 2);
        assert_eq!(recovered, expected);
    }

    #[test]
    fn recovers_with_negative_values() {
        let (recovered, expected) =
            round_with_dropout(&[("alpha", -50), ("beta", 75), ("gamma", -25)], 0);
        assert_eq!(recovered, expected);
    }

    #[test]
    fn forged_share_is_skipped_recovery_succeeds() {
        let round = 9u64;
        let dropped = make_participant("d", 1);
        let h1 = make_participant("h1", 2);
        let h2 = make_participant("h2", 3);
        let h3 = make_participant("h3", 4);

        let dealer = dealer_of(&dropped);
        let shares = split_secret(
            &dropped.dh_private,
            2,
            &[h1.holder_id, h2.holder_id, h3.holder_id],
        )
        .unwrap();
        let mut forged =
            sign_key_shares(&dropped.identity_signing, round, &dealer, &shares).unwrap();
        // Tamper with ONE share's signature; it must be skipped, not abort the
        // round, and the two remaining valid shares must still reconstruct.
        forged[0].signature[0] ^= 0xff;

        let key = reconstruct_dropped_key(round, &dealer, 2, &forged).unwrap();
        assert_eq!(key, dropped.dh_private);
    }

    #[test]
    fn all_shares_forged_yields_insufficient_shares() {
        let round = 9u64;
        let dropped = make_participant("d", 1);
        let holder = make_participant("h", 2);

        let dealer = dealer_of(&dropped);
        let shares = split_secret(&dropped.dh_private, 1, &[holder.holder_id]).unwrap();
        let mut forged =
            sign_key_shares(&dropped.identity_signing, round, &dealer, &shares).unwrap();
        // Tamper with the signature bytes of the only submitted share.
        forged[0].signature[0] ^= 0xff;

        // With no valid share remaining, recovery must fail CLOSED rather than
        // reconstruct from garbage.
        let err = reconstruct_dropped_key(round, &dealer, 1, &forged).unwrap_err();
        assert!(matches!(err, SecureAggError::InsufficientShares { .. }));
    }

    #[test]
    fn insufficient_shares_aborts_recovery() {
        let round = 3u64;
        let dropped = make_participant("d", 1);
        let dealer = dealer_of(&dropped);
        let shares = split_secret(&dropped.dh_private, 3, &[1u8, 2, 3]).unwrap();
        let signed = sign_key_shares(&dropped.identity_signing, round, &dealer, &shares).unwrap();
        // Only provide 2 of the 3 required shares.
        let err = reconstruct_dropped_key(round, &dealer, 3, &signed[..2]).unwrap_err();
        assert!(matches!(err, SecureAggError::InsufficientShares { .. }));
    }

    #[test]
    fn wrong_public_key_aborts_recovery() {
        let round = 5u64;
        let dropped = make_participant("d", 1);
        // Dealer advertises a DIFFERENT x25519 public key than the shared key.
        let mut dealer = dealer_of(&dropped);
        dealer.x25519_public_key = generate_dh_keypair().expect("os rng").public_key;
        let shares = split_secret(&dropped.dh_private, 1, &[1u8]).unwrap();
        let signed = sign_key_shares(&dropped.identity_signing, round, &dealer, &shares).unwrap();
        let err = reconstruct_dropped_key(round, &dealer, 1, &signed).unwrap_err();
        assert!(matches!(err, SecureAggError::ReconstructionMismatch(_)));
    }

    #[test]
    fn mismatched_survivor_maps_are_rejected() {
        // A masked value whose worker has no public key (and vice versa) used
        // to silently corrupt the aggregate; it must now fail loudly.
        let a = make_participant("a", 1);
        let b = make_participant("b", 2);
        let masked: HashMap<String, i64> = [(a.id.clone(), 10i64), (b.id.clone(), 20i64)]
            .into_iter()
            .collect();
        let pubs: HashMap<String, [u8; 32]> = [(a.id.clone(), a.dh_public)].into_iter().collect();
        let err = recover_aggregate(1, &masked, &pubs, &[]).unwrap_err();
        assert!(matches!(err, SecureAggError::InvalidParticipantSet(_)));
    }

    #[test]
    fn dropped_worker_in_survivor_set_is_rejected() {
        // The same worker id cannot be both a survivor and a dropped dealer.
        let survivor = make_participant("s", 1);
        let dropped = make_participant("d", 2);
        let masked: HashMap<String, i64> =
            [(survivor.id.clone(), 5i64), (dropped.id.clone(), 7i64)]
                .into_iter()
                .collect();
        let pubs: HashMap<String, [u8; 32]> = [
            (survivor.id.clone(), survivor.dh_public),
            (dropped.id.clone(), dropped.dh_public),
        ]
        .into_iter()
        .collect();
        let worker = DroppedWorker {
            dealer: dealer_of(&dropped),
            threshold: 1,
            submitted_shares: Vec::new(),
        };
        let err = recover_aggregate(1, &masked, &pubs, &[worker]).unwrap_err();
        assert!(matches!(err, SecureAggError::InvalidParticipantSet(_)));
    }

    #[test]
    fn duplicate_dropped_worker_is_rejected() {
        // Two entries for the same dealer would subtract its residual twice.
        let dropped = make_participant("d", 1);
        let dealer = dealer_of(&dropped);
        let workers = [
            DroppedWorker {
                dealer: dealer.clone(),
                threshold: 1,
                submitted_shares: Vec::new(),
            },
            DroppedWorker {
                dealer,
                threshold: 1,
                submitted_shares: Vec::new(),
            },
        ];
        let err = recover_aggregate(1, &HashMap::new(), &HashMap::new(), &workers).unwrap_err();
        assert!(matches!(err, SecureAggError::InvalidParticipantSet(_)));
    }
}
