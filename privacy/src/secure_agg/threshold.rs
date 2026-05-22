pub fn minimum_threshold(total_workers: usize) -> usize {
    if total_workers == 0 {
        0
    } else {
        (total_workers * 2).div_ceil(3).max(1)
    }
}
