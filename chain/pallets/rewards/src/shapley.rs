use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::{Perbill, RuntimeDebug};
use sp_std::{vec, vec::Vec};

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
    pub total_samples: u32,
    pub total_steps: u32,
    pub commitment_count: u32,
    pub shard_coverage: u32,
    pub quality_score: u32,
}

fn integer_sqrt(value: u128) -> u128 {
    if value <= 1 {
        return value;
    }

    let mut x = value;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + value / x) / 2;
    }
    x
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
    value ^ (value >> 31)
}

fn coalition_utility<AccountId>(
    contributions: &[ContributionScore<AccountId>],
    coalition: &[usize],
) -> u128 {
    let mut total_samples = 0u128;
    let mut total_steps = 0u128;
    let mut total_commitments = 0u128;
    let mut total_shards = 0u128;
    let mut total_quality = 0u128;

    for &index in coalition {
        let contribution = &contributions[index];
        total_samples = total_samples.saturating_add(contribution.total_samples as u128);
        total_steps = total_steps.saturating_add(contribution.total_steps as u128);
        total_commitments = total_commitments.saturating_add(contribution.commitment_count as u128);
        total_shards = total_shards.saturating_add(contribution.shard_coverage as u128);
        total_quality = total_quality.saturating_add(contribution.quality_score as u128);
    }

    let mean_quality = if total_commitments == 0 {
        0
    } else {
        total_quality / total_commitments
    };

    600u128
        .saturating_mul(integer_sqrt(total_samples))
        .saturating_add(300u128.saturating_mul(integer_sqrt(total_steps)))
        .saturating_add(150u128.saturating_mul(integer_sqrt(total_commitments)))
        .saturating_add(1_200u128.saturating_mul(total_shards))
        .saturating_add(
            mean_quality
                .saturating_mul(integer_sqrt(total_commitments))
                .saturating_div(25),
        )
}

pub fn approximate_shapley_weights<AccountId: Clone + Encode>(
    contributions: &[ContributionScore<AccountId>],
) -> Vec<(AccountId, Perbill)> {
    if contributions.is_empty() {
        return Vec::new();
    }

    if contributions.len() == 1 {
        return vec![(contributions[0].account.clone(), Perbill::one())];
    }

    let permutations = ((contributions.len() as u32).saturating_mul(8)).clamp(16, 64) as usize;
    let seed = contributions.iter().enumerate().fold(
        0x1234_5678_9abc_def0u64,
        |acc, (index, contribution)| {
            let account_hash = fnv1a64(&contribution.account.encode());
            let stats_hash = fnv1a64(
                &[
                    contribution.total_samples.to_le_bytes().as_slice(),
                    contribution.total_steps.to_le_bytes().as_slice(),
                    contribution.commitment_count.to_le_bytes().as_slice(),
                    contribution.shard_coverage.to_le_bytes().as_slice(),
                    contribution.quality_score.to_le_bytes().as_slice(),
                ]
                .concat(),
            );
            splitmix64(acc ^ account_hash ^ stats_hash ^ index as u64)
        },
    );

    let mut marginal_totals = vec![0u128; contributions.len()];
    let mut order: Vec<usize> = (0..contributions.len()).collect();
    let mut coalition = Vec::with_capacity(contributions.len());

    for permutation in 0..permutations {
        order.sort_by_key(|&index| {
            let contribution = &contributions[index];
            let account_hash = fnv1a64(&contribution.account.encode());
            (
                splitmix64(seed ^ account_hash ^ ((permutation as u64 + 1) * 0x9e37)),
                index,
            )
        });

        coalition.clear();
        let mut prior_utility = 0u128;
        for &index in &order {
            coalition.push(index);
            let updated_utility = coalition_utility(contributions, &coalition);
            marginal_totals[index] = marginal_totals[index]
                .saturating_add(updated_utility.saturating_sub(prior_utility));
            prior_utility = updated_utility;
        }
    }

    let total_marginal: u128 = marginal_totals.iter().copied().sum();
    if total_marginal == 0 {
        let equal_weight = Perbill::from_rational(1u64, contributions.len() as u64);
        return contributions
            .iter()
            .map(|contribution| (contribution.account.clone(), equal_weight))
            .collect();
    }

    contributions
        .iter()
        .zip(marginal_totals)
        .map(|(contribution, score)| {
            (
                contribution.account.clone(),
                Perbill::from_rational(score, total_marginal),
            )
        })
        .collect()
}
