use std::collections::HashMap;

use flchain_privacy::{
    DealerInfo, DroppedWorker, SecureAggError, aggregate_masked_values, center_lift,
    derive_pairwise_mask, derive_pairwise_mask_with_context, generate_dh_keypair,
    generate_identity_keypair, mask_scalar, mask_vector_mod, minimum_threshold,
    public_key_from_private, recover_aggregate, sign_key_shares, split_secret, sum_masked_values,
};

#[test]
fn pairwise_masks_match_from_both_sides() {
    let alice = generate_dh_keypair().expect("os rng");
    let bob = generate_dh_keypair().expect("os rng");

    let alice_mask = derive_pairwise_mask(&alice.private_key, &bob.public_key, 7, 6).unwrap();
    let bob_mask = derive_pairwise_mask(&bob.private_key, &alice.public_key, 7, 6).unwrap();

    assert_eq!(alice_mask, bob_mask);
}

#[test]
fn masked_vectors_cancel_coordinatewise_to_plaintext_sum() {
    // Three workers mask a vector each; summing the masked vectors coordinate-
    // wise (mod 2^64) must recover the plaintext coordinate sums.
    let workers = ["w-a", "w-b", "w-c"];
    let keys: Vec<_> = workers
        .iter()
        .map(|_| generate_dh_keypair().expect("os rng"))
        .collect();
    let pubkeys: HashMap<String, [u8; 32]> = workers
        .iter()
        .zip(&keys)
        .map(|(id, kp)| (id.to_string(), kp.public_key))
        .collect();

    let plaintext: Vec<Vec<i64>> = vec![
        vec![10, -20, 30, 40],
        vec![1, 2, 3, 4],
        vec![-5, -6, -7, -8],
    ];
    let round = 42u64;
    let start_index = 1000u64; // arbitrary chunk offset
    let bits = 64u32;

    let masked: Vec<Vec<i64>> = workers
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let peers: HashMap<String, [u8; 32]> = pubkeys
                .iter()
                .filter(|(pid, _)| pid.as_str() != *id)
                .map(|(pid, pk)| (pid.clone(), *pk))
                .collect();
            mask_vector_mod(
                &plaintext[i],
                id,
                &keys[i].private_key,
                &keys[i].public_key,
                &peers,
                round,
                start_index,
                bits,
            )
            .unwrap()
        })
        .collect();

    let dim = plaintext[0].len();
    for coord in 0..dim {
        let masked_sum: u64 = masked
            .iter()
            .fold(0u64, |acc, v| acc.wrapping_add(v[coord] as u64));
        let recovered = center_lift(masked_sum, bits);
        let expected: i64 = plaintext.iter().map(|v| v[coord]).sum();
        assert_eq!(recovered, expected, "coordinate {coord} did not cancel");
    }
}

#[test]
fn context_bound_pairwise_masks_match_only_for_same_pair() {
    let alice = generate_dh_keypair().expect("os rng");
    let bob = generate_dh_keypair().expect("os rng");

    let alice_mask = derive_pairwise_mask_with_context(
        &alice.private_key,
        "alice",
        &alice.public_key,
        "bob",
        &bob.public_key,
        7,
        6,
    )
    .unwrap();
    let bob_mask = derive_pairwise_mask_with_context(
        &bob.private_key,
        "bob",
        &bob.public_key,
        "alice",
        &alice.public_key,
        7,
        6,
    )
    .unwrap();
    let replayed_as_carol = derive_pairwise_mask_with_context(
        &alice.private_key,
        "alice",
        &alice.public_key,
        "carol",
        &bob.public_key,
        7,
        6,
    )
    .unwrap();

    assert_eq!(alice_mask, bob_mask);
    assert_ne!(alice_mask, replayed_as_carol);
}

#[test]
fn context_bound_pairwise_mask_matches_cross_language_golden_vector() {
    let alice_private: [u8; 32] = core::array::from_fn(|index| (index + 1) as u8);
    let bob_private: [u8; 32] = core::array::from_fn(|index| (index + 33) as u8);
    let alice_public = public_key_from_private(&alice_private);
    let bob_public = public_key_from_private(&bob_private);

    assert_eq!(
        derive_pairwise_mask_with_context(
            &alice_private,
            "alice",
            &alice_public,
            "bob",
            &bob_public,
            17,
            8,
        )
        .unwrap(),
        0x4594_e97d_2e32_e3b7
    );
}

#[test]
fn masked_values_cancel_to_plaintext_sum() {
    let workers = [
        ("alice".to_string(), 125i64),
        ("bob".to_string(), 250i64),
        ("carol".to_string(), 375i64),
    ];

    let mut values = HashMap::new();
    let mut private_keys = HashMap::new();
    let mut public_keys = HashMap::new();

    for (worker_id, value) in workers {
        let keypair = generate_dh_keypair().expect("os rng");
        values.insert(worker_id.clone(), value);
        private_keys.insert(worker_id.clone(), keypair.private_key);
        public_keys.insert(worker_id, keypair.public_key);
    }

    let masked = aggregate_masked_values(42, &values, &private_keys, &public_keys).unwrap();
    let masked_sum = sum_masked_values(&masked).unwrap();
    let plaintext_sum: i64 = values.values().sum();

    assert_eq!(masked_sum, plaintext_sum);
}

#[test]
fn masked_values_cancel_with_threshold_dropout() {
    let all_workers = ["alice", "bob", "carol", "dave"];
    let active_workers = [
        ("alice".to_string(), 125i64),
        ("bob".to_string(), 250i64),
        ("carol".to_string(), 375i64),
    ];

    let mut values = HashMap::new();
    let mut private_keys = HashMap::new();
    let mut public_keys = HashMap::new();

    for worker_id in all_workers {
        let keypair = generate_dh_keypair().expect("os rng");
        public_keys.insert(worker_id.to_string(), keypair.public_key);
        if let Some((_, value)) = active_workers
            .iter()
            .find(|(active_id, _)| active_id == worker_id)
        {
            values.insert(worker_id.to_string(), *value);
            private_keys.insert(worker_id.to_string(), keypair.private_key);
        }
    }

    let masked = aggregate_masked_values(42, &values, &private_keys, &public_keys).unwrap();
    let masked_sum = sum_masked_values(&masked).unwrap();
    let plaintext_sum: i64 = values.values().sum();

    assert_eq!(masked_sum, plaintext_sum);
}

#[test]
fn masked_values_reject_below_threshold_dropout() {
    let all_workers = ["alice", "bob", "carol", "dave"];
    let active_workers = [("alice".to_string(), 125i64), ("bob".to_string(), 250i64)];

    let mut values = HashMap::new();
    let mut private_keys = HashMap::new();
    let mut public_keys = HashMap::new();

    for worker_id in all_workers {
        let keypair = generate_dh_keypair().expect("os rng");
        public_keys.insert(worker_id.to_string(), keypair.public_key);
        if let Some((_, value)) = active_workers
            .iter()
            .find(|(active_id, _)| active_id == worker_id)
        {
            values.insert(worker_id.to_string(), *value);
            private_keys.insert(worker_id.to_string(), keypair.private_key);
        }
    }

    assert!(aggregate_masked_values(42, &values, &private_keys, &public_keys).is_err());
}

#[test]
fn minimum_threshold_requires_two_thirds_participation() {
    assert_eq!(minimum_threshold(0), 0);
    assert_eq!(minimum_threshold(1), 1);
    assert_eq!(minimum_threshold(2), 2);
    assert_eq!(minimum_threshold(3), 2);
    assert_eq!(minimum_threshold(10), 7);
}

/// A single masked value reveals nothing about the underlying value: masking
/// two different (equal-width) values against the same random keysets differs
/// only by the deterministic plaintext shift mod 2^64, i.e. the masked output
/// is a uniform-mod-2^64 one-time pad. Also asserts the mask spans the full
/// 64-bit width (regression against the old 48-bit, non-modular scheme).
#[test]
fn single_masked_value_is_a_full_width_uniform_pad() {
    let own = generate_dh_keypair().expect("os rng");
    let round = 7u64;
    let v1: i64 = 12_345;
    let v2: i64 = 9_876_543;

    let mut saw_high_bits = false;
    for _ in 0..64 {
        let peer = generate_dh_keypair().expect("os rng");
        // Use a peer id that sorts after "self" so the sign is deterministic.
        let mut peers = HashMap::new();
        peers.insert("zzz-peer".to_string(), peer.public_key);

        let masked1 =
            mask_scalar(v1, "self", &own.private_key, &own.public_key, &peers, round).unwrap();
        let masked2 =
            mask_scalar(v2, "self", &own.private_key, &own.public_key, &peers, round).unwrap();

        // masked(v2) - masked(v1) == v2 - v1  (mod 2^64): the pad cancels.
        assert_eq!(
            (masked2 as u64).wrapping_sub(masked1 as u64),
            (v2 as u64).wrapping_sub(v1 as u64),
        );

        // The pad must use bits above the old 48-bit width at least sometimes.
        if (masked1 as u64) >> 48 != 0 {
            saw_high_bits = true;
        }
    }
    assert!(
        saw_high_bits,
        "masked outputs never set bits above 48 — mask is not full 64-bit width"
    );
}

/// Masks cancel modulo 2^64 and the centered sum recovers the true plaintext
/// sum for a range of participant counts.
#[test]
fn masked_values_cancel_for_various_n() {
    for n in [2usize, 3, 5, 10] {
        let mut values = HashMap::new();
        let mut private_keys = HashMap::new();
        let mut public_keys = HashMap::new();

        for i in 0..n {
            let worker_id = format!("worker-{i:02}");
            let keypair = generate_dh_keypair().expect("os rng");
            // Mix of positive and negative values.
            let value = if i % 2 == 0 {
                (i as i64 + 1) * 1_000
            } else {
                -((i as i64 + 1) * 250)
            };
            values.insert(worker_id.clone(), value);
            private_keys.insert(worker_id.clone(), keypair.private_key);
            public_keys.insert(worker_id, keypair.public_key);
        }

        let masked = aggregate_masked_values(99, &values, &private_keys, &public_keys).unwrap();
        let masked_sum = sum_masked_values(&masked).unwrap();
        let plaintext_sum: i64 = values.values().sum();
        assert_eq!(masked_sum, plaintext_sum, "n = {n}");
    }
}

/// Dropout recovery works in the same modular space: after one worker drops,
/// recovering and cancelling its residual masks yields the survivor sum.
#[test]
fn center_lift_zero_modulus_does_not_panic() {
    // Regression: `mask_modulus_bits == 0` used to underflow the shift
    // `1u128 << (bits - 1)` and panic. Z_{2^0} = Z_1 = {0}, so every
    // accumulator maps to 0.
    for acc in [0u64, 1, 1_000_000, u64::MAX] {
        assert_eq!(center_lift(acc, 0), 0);
    }
}

#[test]
fn low_order_or_non_canonical_peer_public_key_is_rejected() {
    let own = generate_dh_keypair().expect("os rng");
    let round = 7u64;

    // All-zero public key (the u = 0 low-order point).
    let zero = [0u8; 32];
    assert!(matches!(
        derive_pairwise_mask(&own.private_key, &zero, round, 6),
        Err(SecureAggError::InvalidPeerPublicKey)
    ));

    // u = 1 low-order point: canonical encoding but produces an all-zero
    // shared secret, so it must be rejected after the DH.
    let one = {
        let mut pk = [0u8; 32];
        pk[0] = 1;
        pk
    };
    assert!(matches!(
        derive_pairwise_mask(&own.private_key, &one, round, 6),
        Err(SecureAggError::InvalidPeerPublicKey)
    ));

    // Non-canonical encoding: u >= 2^255 - 19 (0xff... with the top bit set).
    let non_canonical = [0xffu8; 32];
    assert!(matches!(
        derive_pairwise_mask(&own.private_key, &non_canonical, round, 6),
        Err(SecureAggError::InvalidPeerPublicKey)
    ));
}

#[test]
fn masked_values_cancel_with_one_dropout_modular() {
    let round = 1234u64;
    let n = 5usize;
    let threshold = minimum_threshold(n) as u8;

    struct P {
        id: String,
        holder: u8,
        dh_priv: [u8; 32],
        dh_pub: [u8; 32],
        id_sign: [u8; 32],
        id_pub: [u8; 32],
        value: i64,
    }

    let participants: Vec<P> = (0..n)
        .map(|i| {
            let dh = generate_dh_keypair().expect("os rng");
            let idk = generate_identity_keypair().unwrap();
            P {
                id: format!("w{i}"),
                holder: (i + 1) as u8,
                dh_priv: dh.private_key,
                dh_pub: dh.public_key,
                id_sign: idk.signing_key,
                id_pub: idk.verifying_key,
                value: (i as i64 + 1) * 1_000,
            }
        })
        .collect();

    let all_pub: HashMap<String, [u8; 32]> = participants
        .iter()
        .map(|p| (p.id.clone(), p.dh_pub))
        .collect();

    // Everyone masks against every peer (including the soon-dropped worker).
    let mut masked: HashMap<String, i64> = HashMap::new();
    for p in &participants {
        let peers: HashMap<String, [u8; 32]> = all_pub
            .iter()
            .filter(|(id, _)| id.as_str() != p.id)
            .map(|(id, pk)| (id.clone(), *pk))
            .collect();
        masked.insert(
            p.id.clone(),
            mask_scalar(p.value, &p.id, &p.dh_priv, &p.dh_pub, &peers, round).unwrap(),
        );
    }

    let dropped = &participants[2];
    masked.remove(&dropped.id);
    let expected: i64 = participants
        .iter()
        .filter(|p| p.id != dropped.id)
        .map(|p| p.value)
        .sum();

    let survivor_pub: HashMap<String, [u8; 32]> = participants
        .iter()
        .filter(|p| p.id != dropped.id)
        .map(|p| (p.id.clone(), p.dh_pub))
        .collect();
    let holder_ids: Vec<u8> = participants
        .iter()
        .filter(|p| p.id != dropped.id)
        .map(|p| p.holder)
        .collect();

    let dealer = DealerInfo {
        worker_id: dropped.id.clone(),
        x25519_public_key: dropped.dh_pub,
        identity_public_key: dropped.id_pub,
    };
    let shares = split_secret(&dropped.dh_priv, threshold, &holder_ids).unwrap();
    let signed = sign_key_shares(&dropped.id_sign, round, &dealer, &shares).unwrap();

    let recovered = recover_aggregate(
        round,
        &masked,
        &survivor_pub,
        &[DroppedWorker {
            dealer,
            threshold,
            submitted_shares: signed,
        }],
    )
    .unwrap();
    assert_eq!(recovered, expected);
}

#[test]
fn non_byte_aligned_modulus_vector_masks_match_stream_and_cancel() {
    let alice = generate_dh_keypair().expect("os rng");
    let bob = generate_dh_keypair().expect("os rng");
    let bits = 12u32;
    let round = 55u64;
    let start_index = 10u64;

    let mut peers_a = HashMap::new();
    peers_a.insert("bob".to_string(), bob.public_key);
    let mut peers_b = HashMap::new();
    peers_b.insert("alice".to_string(), alice.public_key);

    let vals_a = vec![100i64, -200, 300, -400];
    let vals_b = vec![50i64, 75, -125, 250];
    let masked_a = mask_vector_mod(
        &vals_a,
        "alice",
        &alice.private_key,
        &alice.public_key,
        &peers_a,
        round,
        start_index,
        bits,
    )
    .unwrap();
    let masked_b = mask_vector_mod(
        &vals_b,
        "bob",
        &bob.private_key,
        &bob.public_key,
        &peers_b,
        round,
        start_index,
        bits,
    )
    .unwrap();

    let stream = flchain_privacy::derive_pairwise_mask_stream(
        &alice.private_key,
        "alice",
        &alice.public_key,
        "bob",
        &bob.public_key,
        round,
        start_index,
        vals_a.len(),
        bits,
    )
    .unwrap();
    for (i, &m) in stream.iter().enumerate() {
        assert!(m < (1u64 << bits), "stream mask exceeded 2^{bits}");
        // Alice ("alice" < "bob") added `m`; subtracting `m` mod 2^12 recovers vals_a[i].
        let unmasked_a = center_lift((masked_a[i] as u64).wrapping_sub(m), bits);
        assert_eq!(unmasked_a, vals_a[i]);
        let sum = center_lift((masked_a[i] as u64).wrapping_add(masked_b[i] as u64), bits);
        assert_eq!(sum, vals_a[i] + vals_b[i]);
    }
}
