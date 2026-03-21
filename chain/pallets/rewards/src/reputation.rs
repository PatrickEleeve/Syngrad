pub const MAX_REPUTATION: u32 = 10_000;
pub const DEFAULT_REPUTATION: u32 = 7_000;

pub fn update_reputation(current: u32, contribution_score: u32, slashed: bool) -> u32 {
    let current = current.min(MAX_REPUTATION);
    let contribution_score = contribution_score.min(MAX_REPUTATION);

    if slashed {
        current.saturating_sub(1_500)
    } else {
        (((current as u64) * 7 + (contribution_score as u64) * 3) / 10) as u32
    }
}
