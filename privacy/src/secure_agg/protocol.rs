use std::collections::HashMap;

use crate::secure_agg::mask_scalar;

pub fn aggregate_masked_values(round: u64, values: &HashMap<String, i64>) -> HashMap<String, i64> {
    let peers = values.keys().cloned().collect::<Vec<_>>();
    values
        .iter()
        .map(|(worker_id, value)| {
            let peer_ids = peers
                .iter()
                .filter(|peer| *peer != worker_id)
                .cloned()
                .collect::<Vec<_>>();
            (
                worker_id.clone(),
                mask_scalar(*value, worker_id, &peer_ids, round),
            )
        })
        .collect()
}
