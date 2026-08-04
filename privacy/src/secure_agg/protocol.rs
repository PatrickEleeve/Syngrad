use std::collections::HashMap;

use crate::secure_agg::masking::{DEFAULT_MASK_MODULUS_BITS, center_lift};
use crate::secure_agg::{SecureAggError, mask_scalar, minimum_threshold, public_key_from_private};

/// TEST/SIMULATION-ONLY helper. Do NOT use in production.
///
/// # SECURITY WARNING — never run this on the aggregator
///
/// This function collects every worker's PRIVATE X25519 key into one place
/// (`private_keys`) and masks each worker's value against its peers. In the
/// real protocol a worker masks its OWN value locally with its own private key
/// and only ever sends the masked result to the aggregator; private keys must
/// never leave the worker, so the aggregator must never be able to call this.
/// It exists only for round-trip tests and simulation harnesses that emulate
/// the full set of participants in one process.
///
/// # Masking-convention caveat (incompatible with dropout recovery)
///
/// This helper adds masks only over the ACTIVE set (`values.keys()`), i.e. the
/// survivors' own peer set, and requires the private key of every active
/// worker. That is a DIFFERENT convention from
/// [`recover_aggregate`](crate::secure_agg::recover_aggregate) /
/// [`dropped_worker_residual`](crate::secure_agg::dropped_worker_residual),
/// which assume the masks were computed over the FULL participant set and that
/// each dropped worker's residual pairwise masks are cancelled from the
/// survivor sum. The two conventions are NOT interchangeable: do not feed the
/// output of this helper into the dropout-recovery functions, and do not mix
/// the full-set masking assumption of `recover_aggregate` with the survivor-
/// set masking performed here.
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

/// Sum masked values over the default `2^64` output group (masks cancel mod
/// `2^k`), returning the centered aggregate.
pub fn sum_masked_values(masked_values: &HashMap<String, i64>) -> Result<i64, SecureAggError> {
    Ok(sum_masked_values_mod(
        masked_values,
        DEFAULT_MASK_MODULUS_BITS,
    ))
}

/// Sum masked values over the output group `Z_{2^mask_modulus_bits}` using
/// wrapping arithmetic and centered-lift the result. Because the pairwise masks
/// cancel modulo `2^k`, this recovers the true (signed) sum whenever it fits in
/// `[-2^{k-1}, 2^{k-1})`.
pub fn sum_masked_values_mod(masked_values: &HashMap<String, i64>, mask_modulus_bits: u32) -> i64 {
    let acc = masked_values
        .values()
        .fold(0u64, |acc, value| acc.wrapping_add(*value as u64));
    center_lift(acc, mask_modulus_bits)
}
