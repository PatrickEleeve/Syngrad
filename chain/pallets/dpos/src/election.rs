use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::DelegateCandidate;

pub fn elect_delegates<AccountId: Clone + Ord>(
    candidates: &[DelegateCandidate<AccountId>],
    count: usize,
) -> Vec<DelegateCandidate<AccountId>> {
    let mut ranked = candidates.to_vec();
    ranked.sort_by(|left, right| {
        right
            .stake
            .cmp(&left.stake)
            .then_with(|| right.reputation.cmp(&left.reputation))
            .then_with(|| left.delegate_id.cmp(&right.delegate_id))
            .then(Ordering::Equal)
    });
    ranked.into_iter().take(count).collect()
}
