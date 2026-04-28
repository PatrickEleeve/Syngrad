pub fn delegate_for_slot<AccountId: Clone>(
    delegate_ids: &[AccountId],
    slot: u64,
) -> Option<AccountId> {
    if delegate_ids.is_empty() {
        None
    } else {
        Some(delegate_ids[slot as usize % delegate_ids.len()].clone())
    }
}
