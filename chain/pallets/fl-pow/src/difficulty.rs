pub fn adjust_difficulty(
    current_k: u32,
    actual_round_time_ms: u64,
    target_round_time_ms: u64,
) -> u32 {
    let ratio = actual_round_time_ms as f64 / target_round_time_ms as f64;
    let clamped_ratio = ratio.clamp(0.75, 1.25);
    let new_k = (current_k as f64 * clamped_ratio) as u32;
    new_k.clamp(50, 500)
}
