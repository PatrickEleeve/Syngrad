use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::{Perbill, RuntimeDebug};
use sp_std::vec::Vec;

#[derive(
    Clone,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct ContributionScore<AccountId> {
    pub account: AccountId,
    pub utility_gain: u32,
    pub num_samples: u32,
    pub audit_passed: bool,
}

pub fn approximate_shapley_weights<AccountId: Clone>(
    contributions: &[ContributionScore<AccountId>],
) -> Vec<(AccountId, Perbill)> {
    if contributions.is_empty() {
        return Vec::new();
    }

    let mut total_score = 0u128;
    let mut scored = Vec::with_capacity(contributions.len());
    for contribution in contributions {
        let sample_factor = (u32::BITS - contribution.num_samples.max(1).leading_zeros()) as u128;
        let audit_factor = if contribution.audit_passed {
            2u128
        } else {
            1u128
        };
        let raw_score = (contribution.utility_gain as u128)
            .saturating_mul(sample_factor.max(1))
            .saturating_mul(audit_factor);
        total_score = total_score.saturating_add(raw_score);
        scored.push((contribution.account.clone(), raw_score));
    }

    if total_score == 0 {
        let equal_weight = Perbill::from_rational(1u64, contributions.len() as u64);
        return contributions
            .iter()
            .map(|contribution| (contribution.account.clone(), equal_weight))
            .collect();
    }

    scored
        .into_iter()
        .map(|(account, raw_score)| (account, Perbill::from_rational(raw_score, total_score)))
        .collect()
}
