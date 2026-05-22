use std::collections::HashMap;

use flchain_privacy::{
    aggregate_masked_values, derive_pairwise_mask, derive_pairwise_mask_with_context,
    generate_dh_keypair, minimum_threshold, sum_masked_values,
};

#[test]
fn pairwise_masks_match_from_both_sides() {
    let alice = generate_dh_keypair();
    let bob = generate_dh_keypair();

    let alice_mask = derive_pairwise_mask(&alice.private_key, &bob.public_key, 7, 6).unwrap();
    let bob_mask = derive_pairwise_mask(&bob.private_key, &alice.public_key, 7, 6).unwrap();

    assert_eq!(alice_mask, bob_mask);
}

#[test]
fn context_bound_pairwise_masks_match_only_for_same_pair() {
    let alice = generate_dh_keypair();
    let bob = generate_dh_keypair();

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
        let keypair = generate_dh_keypair();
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
        let keypair = generate_dh_keypair();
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
        let keypair = generate_dh_keypair();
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
