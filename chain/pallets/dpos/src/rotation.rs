pub fn delegate_for_slot<AccountId: Clone>(
    delegate_ids: &[AccountId],
    slot: u64,
) -> Option<AccountId> {
    if delegate_ids.is_empty() {
        None
    } else {
        let index = (slot % (delegate_ids.len() as u64)) as usize;
        Some(delegate_ids[index].clone())
    }
}
