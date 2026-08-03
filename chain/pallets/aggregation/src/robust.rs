//! S6a — robust outlier statistic over the opened coordinate projection.
//!
//! Secure aggregation means nobody sees an individual update vector, so
//! Krum / trimmed-mean / coordinate-median over full updates is impossible
//! **by construction**. But the chain *does* see every participant's opened
//! coordinates — a random projection chosen AFTER the updates were committed
//! — and that is enough to run the same statistics on a low-dimensional
//! shadow of the update.
//!
//! What this buys, precisely: an adversarial update that stays invisible in a
//! uniformly random projection must be small in the vast majority of
//! coordinates, which bounds its influence on the aggregate. It does **not**
//! stop a slow, well-below-threshold, coordinated backdoor. That residual is
//! real; S5's cross-round alignment history is where it should be watched.
//!
//! **This half is OBSERVE-ONLY (S6a).** It publishes who *would* be excluded
//! and gives S5 a partition to score against. Actually removing them from
//! the aggregate is S6b, deferred behind a genuine three-way deadlock in the
//! data plane (see docs/FLPOW_SECURITY.md S6).
//!
//! Integer-only by necessity — this runs in the runtime, where floats are
//! banned for determinism. Every widening step is explicit and every
//! overflow resolves toward "not an outlier", because the alternative is
//! publishing an exclusion caused by arithmetic rather than by behaviour.

use sp_std::vec::Vec;

/// Tunables for [`excluded_participants`]. Kept as a struct rather than
/// loose arguments so a caller cannot silently transpose two `u32`s.
#[derive(Clone, Copy, Debug)]
pub struct RobustParams {
    /// Deviation multiple, ×100 (`350` = 3.5·MAD). Integer because the
    /// runtime has no floats.
    pub tau_x100: u32,
    /// A worker is flagged once more than this fraction (basis points) of
    /// the opened coordinates are outliers.
    pub coord_budget_bps: u16,
    /// Floor on MAD, as basis points of the coordinate's median absolute
    /// value. MAD = 0 is NOT an edge case — a coordinate where most
    /// participants agree exactly makes an unfloored z infinite for every
    /// worker that differs at all, which would flag the entire cohort.
    pub mad_floor_bps: u16,
    /// Below this many participants the statistic is skipped entirely.
    /// Median and MAD are not estimators on 2–4 samples, and a small cohort
    /// is exactly where one honest worker looks like an outlier.
    pub min_cohort: u32,
}

/// Indices (into `sketches`) of participants the robust statistic flags.
///
/// `sketches[i]` is participant *i*'s opened coordinate vector, all in
/// derivation order and all the same length — `close_openings` has already
/// enforced a common `vector_len`. Returns an empty vec when the cohort is
/// too small or the vectors are ragged: "we could not compute it" must not
/// masquerade as "nobody was an outlier", so callers that care about the
/// distinction should check `is_applicable` first.
pub fn excluded_participants(sketches: &[&[i128]], params: RobustParams) -> Vec<u32> {
    if !is_applicable(sketches, params) {
        return Vec::new();
    }
    let dim = sketches[0].len();
    let budget = coord_budget(dim, params.coord_budget_bps);

    let mut outlier_counts = sp_std::vec![0u32; sketches.len()];
    let mut column: Vec<i128> = Vec::with_capacity(sketches.len());
    let mut spread: Vec<i128> = Vec::with_capacity(sketches.len());

    for coord in 0..dim {
        column.clear();
        for sketch in sketches {
            column.push(sketch[coord]);
        }
        let median = median_of(&mut column);

        // MAD, and the absolute-value median that floors it. Recomputing the
        // column is cheaper than keeping two sorted copies around.
        spread.clear();
        for sketch in sketches {
            spread.push(sketch[coord].saturating_sub(median).saturating_abs());
        }
        let mad = median_of(&mut spread);

        spread.clear();
        for sketch in sketches {
            spread.push(sketch[coord].saturating_abs());
        }
        let median_abs = median_of(&mut spread);

        // The floor must not vanish through integer truncation. At a
        // coordinate where everyone sits at 50, a 1% floor computes to 0.5
        // and truncates to 0 — which skips the coordinate entirely and lets
        // an outlier at 50_000 pass unflagged. Any coordinate with nonzero
        // magnitude therefore gets a floor of at least one unit.
        let floor = if median_abs > 0 {
            median_abs
                .saturating_mul(params.mad_floor_bps as i128)
                .saturating_div(10_000)
                .max(1)
        } else {
            0
        };
        let mad_eff = mad.max(floor);
        if mad_eff <= 0 {
            // Every participant agrees exactly at this coordinate (or all
            // are zero). There is no dispersion to be an outlier against, so
            // charging anyone here would be an artefact of the statistic.
            continue;
        }

        // |v - median| > tau * mad_eff, in ×100 fixed point on both sides.
        let Some(threshold) = mad_eff.checked_mul(params.tau_x100 as i128) else {
            // The threshold overflowed i128, so it is astronomically large
            // and nothing clears it. Resolving toward "not an outlier" keeps
            // arithmetic from manufacturing an exclusion.
            continue;
        };
        for (index, sketch) in sketches.iter().enumerate() {
            let deviation = sketch[coord].saturating_sub(median).saturating_abs();
            let Some(scaled) = deviation.checked_mul(100) else {
                continue;
            };
            if scaled > threshold {
                outlier_counts[index] = outlier_counts[index].saturating_add(1);
            }
        }
    }

    outlier_counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > budget)
        .map(|(index, _)| index as u32)
        .collect()
}

/// Whether the statistic can be computed at all for this cohort.
///
/// Separate from [`excluded_participants`] so a caller can tell "checked,
/// nobody flagged" from "not checked" — reporting the second as the first is
/// how a coverage gap turns into a false sense of safety.
pub fn is_applicable(sketches: &[&[i128]], params: RobustParams) -> bool {
    if (sketches.len() as u32) < params.min_cohort.max(1) {
        return false;
    }
    let dim = sketches[0].len();
    dim > 0 && sketches.iter().all(|sketch| sketch.len() == dim)
}

/// How many outlier coordinates a worker may have before being flagged.
///
/// Always at least 1: a zero budget would flag any worker differing at a
/// single coordinate, which on a 256-coordinate projection is every honest
/// worker.
fn coord_budget(dim: usize, budget_bps: u16) -> u32 {
    let scaled = (dim as u64).saturating_mul(budget_bps as u64) / 10_000;
    (scaled as u32).max(1)
}

/// Lower median (element `n/2` of the sorted values) — deterministic and
/// integer, where an averaging median would need a rounding convention that
/// every reimplementation would have to match exactly.
///
/// Sorts `values` in place; the caller owns the scratch buffer.
fn median_of(values: &mut Vec<i128>) -> i128 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    values[values.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARAMS: RobustParams = RobustParams {
        tau_x100: 350,
        coord_budget_bps: 2_000, // 20% of coordinates
        mad_floor_bps: 100,      // 1% of the coordinate's median magnitude
        min_cohort: 5,
    };

    fn refs(rows: &[Vec<i128>]) -> Vec<&[i128]> {
        rows.iter().map(|row| row.as_slice()).collect()
    }

    #[test]
    fn an_honest_cohort_excludes_nobody() {
        // Ordinary spread around a common direction must not flag anyone.
        // If this regresses, the statistic excludes honest workers, which is
        // worse than not running it at all.
        let rows: Vec<Vec<i128>> = (0..8)
            .map(|i| {
                (0..16)
                    .map(|c| 1_000 + (c as i128 * 7) + i as i128 * 3)
                    .collect()
            })
            .collect();
        assert!(excluded_participants(&refs(&rows), PARAMS).is_empty());
    }

    #[test]
    fn a_coordinate_wise_outlier_is_flagged() {
        let mut rows: Vec<Vec<i128>> = (0..8)
            .map(|i| {
                (0..16)
                    .map(|c| 1_000 + (c as i128 * 7) + i as i128 * 3)
                    .collect()
            })
            .collect();
        // One worker blown far off in most coordinates — the shape a
        // norm-bounded-but-adversarial update leaves in a random projection.
        for coord in 0..14 {
            rows[3][coord] = 900_000;
        }
        assert_eq!(excluded_participants(&refs(&rows), PARAMS), sp_std::vec![3]);
    }

    #[test]
    fn an_outlier_within_the_coordinate_budget_is_not_flagged() {
        let mut rows: Vec<Vec<i128>> = (0..8)
            .map(|i| {
                (0..16)
                    .map(|c| 1_000 + (c as i128 * 7) + i as i128 * 3)
                    .collect()
            })
            .collect();
        // 2 of 16 coordinates = 12.5%, under the 20% budget. A worker with a
        // couple of genuinely large coordinates is normal, not Byzantine.
        rows[5][0] = 900_000;
        rows[5][1] = 900_000;
        assert!(excluded_participants(&refs(&rows), PARAMS).is_empty());
    }

    #[test]
    fn a_cohort_below_the_minimum_is_skipped_entirely() {
        // Median/MAD are not estimators on 2-4 samples, and a small cohort is
        // exactly where one honest worker looks like an outlier. Skipping
        // must be visible as `!is_applicable`, not as an empty result that
        // reads like a clean bill of health.
        let rows: Vec<Vec<i128>> =
            sp_std::vec![sp_std::vec![1i128, 2, 3], sp_std::vec![1_000_000i128, 2, 3],];
        assert!(!is_applicable(&refs(&rows), PARAMS));
        assert!(excluded_participants(&refs(&rows), PARAMS).is_empty());
    }

    #[test]
    fn an_identical_cohort_flags_nobody_despite_zero_mad() {
        // MAD = 0 is the common case, not an edge case. Unfloored, the
        // z-score is infinite for anyone differing at all — here everyone is
        // identical, so the coordinate must simply be skipped.
        let rows: Vec<Vec<i128>> = (0..6).map(|_| sp_std::vec![50i128; 12]).collect();
        assert!(excluded_participants(&refs(&rows), PARAMS).is_empty());

        // ...and with ONE differing worker, the MAD floor (1% of median
        // magnitude) is what decides, rather than a divide-by-zero.
        let mut rows = rows;
        for coord in 0..12 {
            rows[2][coord] = 50_000;
        }
        assert_eq!(excluded_participants(&refs(&rows), PARAMS), sp_std::vec![2]);
    }

    #[test]
    fn a_small_magnitude_floor_does_not_truncate_the_check_away() {
        // Regression: the MAD floor is `median_abs * bps / 10_000` in integer
        // arithmetic, so at a coordinate where everyone sits at 50 a 1% floor
        // computes to 0.5 and truncates to 0 — which skipped the coordinate
        // and let a 1000x outlier through unflagged. The statistic silently
        // did nothing on any small-magnitude projection.
        let mut rows: Vec<Vec<i128>> = (0..6).map(|_| sp_std::vec![50i128; 12]).collect();
        for coord in 0..12 {
            rows[4][coord] = 50_000;
        }
        assert_eq!(excluded_participants(&refs(&rows), PARAMS), sp_std::vec![4]);
    }

    #[test]
    fn all_zero_coordinates_never_flag_anyone() {
        let rows: Vec<Vec<i128>> = (0..6).map(|_| sp_std::vec![0i128; 8]).collect();
        assert!(excluded_participants(&refs(&rows), PARAMS).is_empty());
    }

    #[test]
    fn ragged_vectors_are_not_scored() {
        let rows: Vec<Vec<i128>> = sp_std::vec![
            sp_std::vec![1i128, 2, 3],
            sp_std::vec![1i128, 2],
            sp_std::vec![1i128, 2, 3],
            sp_std::vec![1i128, 2, 3],
            sp_std::vec![1i128, 2, 3],
        ];
        assert!(!is_applicable(&refs(&rows), PARAMS));
    }

    #[test]
    fn extreme_values_resolve_toward_not_an_outlier() {
        // i128 saturation must never manufacture an exclusion: a worker
        // slashed (later, under S6b) because arithmetic overflowed rather
        // than because it misbehaved is the worst failure this code has.
        let mut rows: Vec<Vec<i128>> = (0..6).map(|_| sp_std::vec![i128::MAX; 8]).collect();
        rows[1] = sp_std::vec![i128::MIN; 8];
        let flagged = excluded_participants(&refs(&rows), PARAMS);
        assert!(
            flagged.is_empty() || flagged == sp_std::vec![1],
            "saturation must not flag the majority, got {flagged:?}"
        );
    }

    #[test]
    fn the_budget_is_never_zero() {
        // A zero budget would flag any worker differing at a single
        // coordinate — on a 256-coordinate projection that is everyone.
        assert_eq!(coord_budget(4, 1), 1);
        assert_eq!(coord_budget(0, 5_000), 1);
        assert_eq!(coord_budget(256, 2_000), 51);
    }
}
