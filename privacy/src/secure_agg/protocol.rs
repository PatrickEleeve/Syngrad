use std::collections::HashMap;

use crate::secure_agg::{SecureAggError, mask_scalar, minimum_threshold, public_key_from_private};

pub fn aggregate_masked_values(
    round: u64,
    values: &HashMap<String, i64>,
    private_keys: &HashMap<String, [u8; 32]>,
    public_keys: &HashMap<String, [u8; 32]>,
) -> Result<HashMap<String, i64>, SecureAggError> {
    let required = minimum_threshold(public_keys.len());
    if values.len() < required {
        return Err(SecureAggError::InsufficientParticipants {
            active: values.len(),
            required,
        });
    }

    let mut masked = HashMap::with_capacity(values.len());

    for (worker_id, value) in values {
        let private_key = private_keys
            .get(worker_id)
            .ok_or_else(|| SecureAggError::MissingPrivateKey(worker_id.clone()))?;
        let own_public_key = public_keys
            .get(worker_id)
            .ok_or_else(|| SecureAggError::MissingPeerKey(worker_id.clone()))?;
        if public_key_from_private(private_key) != *own_public_key {
            return Err(SecureAggError::KeyMismatch(worker_id.clone()));
        }

        let mut peer_keys = HashMap::with_capacity(values.len().saturating_sub(1));
        for peer_id in values.keys() {
            if peer_id == worker_id {
                continue;
            }
            let peer_key = public_keys
                .get(peer_id)
                .ok_or_else(|| SecureAggError::MissingPeerKey(peer_id.clone()))?;
            peer_keys.insert(peer_id.clone(), *peer_key);
        }

        masked.insert(
            worker_id.clone(),
            mask_scalar(
                *value,
                worker_id,
                private_key,
                own_public_key,
                &peer_keys,
                round,
            )?,
        );
    }

    Ok(masked)
}

pub fn sum_masked_values(masked_values: &HashMap<String, i64>) -> Result<i64, SecureAggError> {
    let sum = masked_values
        .values()
        .fold(0i128, |acc, value| acc + i128::from(*value));
    i64::try_from(sum).map_err(|_| SecureAggError::MaskOverflow)
}
