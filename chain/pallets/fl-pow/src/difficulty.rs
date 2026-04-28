pub fn adjust_difficulty(
    current_k: u32,
    actual_round_time_ms: u64,
    target_round_time_ms: u64,
    min_k: u32,
    max_k: u32,
) -> u32 {
    if target_round_time_ms == 0 || actual_round_time_ms == 0 {
        return current_k.clamp(min_k, max_k);
    }
    let ratio = target_round_time_ms as f64 / actual_round_time_ms as f64;
    let clamped_ratio = ratio.clamp(0.75, 1.25);
    let new_k = (current_k as f64 * clamped_ratio) as u32;
    new_k.clamp(min_k, max_k)
}
