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
    // Integer-only arithmetic: floating point in the WASM runtime is a
    // determinism hazard and is avoided in consensus paths. Equivalent to the
    // previous `current_k * clamp(target/actual, 0.75, 1.25)` — both floor
    // toward zero and the ±25% bounds coincide under integer division.
    let scaled = (current_k as u128).saturating_mul(target_round_time_ms as u128)
        / (actual_round_time_ms as u128);
    let lower = (current_k as u128) * 3 / 4; // -25%
    let upper = (current_k as u128) * 5 / 4; // +25%
    let clamped = scaled.clamp(lower, upper);
    let new_k = u32::try_from(clamped).unwrap_or(u32::MAX);
    new_k.clamp(min_k, max_k)
}
