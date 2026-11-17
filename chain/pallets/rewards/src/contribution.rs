//! ContributionWeight helper (spec 14 rename of the former `shapley.rs`). It is
//! a permutation-sampling approximation over a concave resource/quality
//! utility, not coalition-model validation loss. Current
//! `settle_epoch_rewards_batch` uses [`quality_factor_bps`] directly and does
//! not use these normalized weights.
//!
//! ## Weighting-function properties (Sybil resistance)
//!
//! The coalition utility is **concave in every additive resource** — samples,
//! steps and commitment count enter through an integer square root of the
//! COALITION TOTAL, and shard coverage is a plain additive total — so
//! splitting one identity's contribution across k Sybil identities never
//! increases the grand-coalition utility, and the normalized weights always
//! sum to (at most) one. For callers of this helper, the per-commitment sample
//! cap applied at observer time (`Config::MaxSamplesPerCommitment`) keeps a
//! Sybil split from increasing the helper's combined normalized allocation
//! (locked in by `sybil_split_does_not_increase_total_reward` and the proptest
//! suite in `tests.rs`). No change to the base utility was
//! needed for the Sybil property: it was already sqrt-concave; spec 14 only
//! adds the per-identity multipliers below (which are split-neutral — a
//! clone inherits the same factors).
//!
//! ## Scoring inputs (spec 14)
//!
//! On top of the helper's marginal over (samples, steps, commitments,
//! shard coverage, quality), each worker's marginal total is scaled by a
//! per-identity multiplier folding in:
//!
//! * **audit pass rate** — `(1 + passes) / (1 + passes + failures)` (≤ 1,
//!   neutral with no audits; failures additionally hard-exclude at
//!   settlement via the existing `EpochAuditFailures` slash gate);
//! * **reliability** — chain-maintained task-registry
//!   `WorkerCapabilities.reliability_bps`, mapped to `[0.5, 1.0]`;
//! * **clipped loss delta** — the attestation committee's median
//!   `report_round_loss` value for the epoch's finalized round, clipped to
//!   `±max_loss_delta_milli` and mapped to a `[0.4, 1.6]` factor. Worker
//!   alignment turns the round-level delta into a per-worker signal.

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::{Perbill, RuntimeDebug};
use sp_std::{vec, vec::Vec};

/// Fallback loss-delta clip bound (milli-units) used by the deprecated
/// [`crate::approximate_shapley_weights`] alias; the pallet passes its
/// `Config::MaxLossDeltaMilli` instead.
pub const DEFAULT_MAX_LOSS_DELTA_MILLI: u32 = 1_000;

/// Raw contribution components for one `(task, epoch, worker)`. Kept
/// separately from [`ContributionScore`] so settlement can subtract a failed
/// task without losing the aggregate for the worker's clean tasks.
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
pub struct TaskContributionScore {
    pub total_samples: u32,
    pub total_steps: u32,
    pub commitment_count: u32,
    pub shard_coverage: u32,
    pub quality_score: u32,
}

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
    /// Accepted samples, capped per commitment at observer time
    /// (`Config::MaxSamplesPerCommitment`) so self-reported inflation
    /// stops paying.
    pub total_samples: u32,
    pub total_steps: u32,
    pub commitment_count: u32,
    pub shard_coverage: u32,
    pub quality_score: u32,
    /// Audits resolved `passed` for this (epoch, worker) — spec 14.
    pub audit_passes: u32,
    /// Audits resolved `failed` for this (epoch, worker) — spec 14. A
    /// failing worker is normally hard-excluded at settlement; the field
    /// keeps the pass-rate math total.
    pub audit_failures: u32,
    /// Task-registry `WorkerCapabilities.reliability_bps` snapshot taken at
    /// settlement time — spec 14.
    pub reliability_bps: u16,
    /// Clipped committee-median round loss delta (milli-units, positive =
    /// loss reduction) for the worker's V2 tasks this epoch — spec 14.
    ///
    /// This is a PER-ROUND value: identical for every worker in the task and
    /// epoch. On its own it carries no individual information, which is why
    /// `alignment_bps` scales it.
    pub loss_delta_milli: i32,
    /// S5: this worker's leave-one-out alignment with the round's consensus
    /// direction, in bps (±10_000). `10_000` = pulled with the cohort at
    /// typical magnitude, `0` = contributed nothing (or no signal available),
    /// negative = pulled against it.
    ///
    /// Scales `loss_delta_milli` in `score_multiplier`, which is what turns
    /// the α = 0.6 term from a per-round constant into a per-worker signal.
    /// A free-rider submitting a well-formed near-zero update lands near 0
    /// here and forfeits the entire performance bonus.
    pub alignment_bps: i32,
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

    let mean_quality = total_quality.checked_div(total_commitments).unwrap_or(0);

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

/// Per-identity multiplier folding audit pass rate, reliability and the
/// clipped loss/alignment signal into a quality score (see module docs).
/// Returned as a `(numerator, denominator)` fixed-point factor: the helper uses
/// ratios between identities. Live [`quality_factor_bps`] instead uses a
/// fully funded neutral baseline with performance discounts.
fn score_multiplier<AccountId>(
    score: &ContributionScore<AccountId>,
    max_loss_delta_milli: u32,
) -> (u128, u128) {
    // Audit pass rate (≤ 1, neutral with no audits): (1 + p) / (1 + p + f).
    let pass_numerator = 1u128.saturating_add(score.audit_passes as u128);
    let pass_denominator = pass_numerator.saturating_add(score.audit_failures as u128);

    // Reliability in [0.5, 1.0]: 5_000 + reliability_bps / 2.
    let reliability_bps = 5_000u128 + (score.reliability_bps.min(10_000) as u128) / 2;

    // Performance: clipped delta mapped to [4_000, 16_000] bps. Positive
    // delta = loss reduction = boost.
    //
    // S5: the round delta says whether the ROUND helped; the alignment says
    // whether THIS worker pulled with it, and at what magnitude. Their
    // product is the per-worker performance signal. Before this the term was
    // a per-round constant, so free-riding with a well-formed near-zero
    // update earned exactly as much as real work.
    let max_delta = max_loss_delta_milli.max(1) as i128;
    let clipped = (score.loss_delta_milli as i128).clamp(-max_delta, max_delta);
    let alignment = (score.alignment_bps as i128).clamp(-10_000, 10_000);
    let effective = clipped.saturating_mul(alignment) / 10_000;
    let perf_bps = (10_000i128 + effective.saturating_mul(6_000) / max_delta) as u128;

    (
        pass_numerator
            .saturating_mul(reliability_bps)
            .saturating_mul(perf_bps),
        pass_denominator,
    )
}

/// This identity's OWN quality factor in bps (0..=10_000), independent of
/// whoever else settles in the same batch.
///
/// This is the live settlement factor. It depends only on the worker's own
/// audit record, reliability, and loss/alignment signal, so permissionless
/// batch boundaries cannot change the worker's quality adjustment.
pub fn quality_factor_bps<AccountId>(
    score: &ContributionScore<AccountId>,
    max_loss_delta_milli: u32,
) -> u32 {
    // Escrow funds one base reward, not a 1.6x performance bonus. Use a
    // neutral 100% baseline and discount disagreement with a useful round;
    // harmful rounds discount positively aligned workers instead. This
    // retains the zero-update distinction without burning 37.5% by default.
    let passes = 1u128 + u128::from(score.audit_passes);
    let audits = passes + u128::from(score.audit_failures);
    let reliability = 5_000u128 + u128::from(score.reliability_bps.min(10_000)) / 2;
    let max_delta = i128::from(max_loss_delta_milli.max(1));
    let delta = i128::from(score.loss_delta_milli).clamp(-max_delta, max_delta);
    let alignment = i128::from(score.alignment_bps).clamp(-10_000, 10_000);
    let shortfall = if delta >= 0 {
        10_000 - alignment
    } else {
        10_000 + alignment
    };
    let penalty = delta.abs() * shortfall * 6_000 / (max_delta * 10_000);
    let performance = (10_000 - penalty).clamp(2_500, 10_000) as u128;
    (passes * reliability * performance / (audits * 10_000)) as u32
}

/// Compute normalized ContributionWeights for callers that explicitly opt into
/// the concave-utility permutation helper. Current payout settlement does not
/// call this function. `max_loss_delta_milli` is the loss-delta clip bound.
///
/// Renamed from `approximate_shapley_weights` in spec 14; the deprecated
/// alias in the crate root forwards here for one release.
pub fn contribution_weights<AccountId: Clone + Encode>(
    contributions: &[ContributionScore<AccountId>],
    max_loss_delta_milli: u32,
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

    // Spec 14: fold the per-identity multipliers (audit pass rate,
    // reliability, clipped loss delta) into the marginals before
    // normalization.
    let adjusted_totals: Vec<u128> = contributions
        .iter()
        .zip(marginal_totals.iter())
        .map(|(contribution, marginal)| {
            let (numerator, denominator) = score_multiplier(contribution, max_loss_delta_milli);
            marginal
                .saturating_mul(numerator)
                .saturating_div(denominator.max(1))
        })
        .collect();

    let total_adjusted: u128 = adjusted_totals
        .iter()
        .fold(0u128, |acc, value| acc.saturating_add(*value));
    if total_adjusted == 0 {
        let equal_weight = Perbill::from_rational(1u64, contributions.len() as u64);
        return contributions
            .iter()
            .map(|contribution| (contribution.account.clone(), equal_weight))
            .collect();
    }

    contributions
        .iter()
        .zip(adjusted_totals)
        .map(|(contribution, score)| {
            (
                contribution.account.clone(),
                Perbill::from_rational(score, total_adjusted),
            )
        })
        .collect()
}
