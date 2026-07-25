//! S5 — per-worker contribution signal from the opened projection.
//!
//! The gap this closes (G5): `ContributionScore.loss_delta_milli` is the
//! committee median for the *round*, so every worker in a task/epoch gets an
//! identical value and the α = 0.6 "performance-dominant" reward term carries
//! **zero** individual information. Free-riding with a well-formed near-zero
//! update earns the same as real work, net of audit risk.
//!
//! The fix uses data the chain already has: every participant's verified
//! opened coordinates, at the same chain-derived indices.
//!
//! ```text
//! loo_c   = agg[c] − open_i[c]                        # leave-one-out
//! raw_i   = Σ_c clamp(open_i[c], ±cap) · sign(loo_c)   # signed, keeps magnitude
//! align_i = clamp(raw_i · 10_000 / max(median_j|raw_j|, 1), ±10_000)
//! ```
//!
//! Two properties are load-bearing, and the first draft of this design got
//! both wrong (see docs/FLPOW_SECURITY.md S5):
//!
//! * **It must keep magnitude.** Normalising by the worker's own norm makes
//!   the score scale-invariant, so a free-rider submitting a correctly-
//!   *directed* but tiny update scores identically to a worker doing
//!   full-magnitude honest work — precisely the free-riding this exists to
//!   price. Normalisation is therefore by the COHORT (`median_j|raw_j|`).
//! * **It must be leave-one-out.** Scoring against an aggregate that
//!   includes the worker means everyone is partly aligned with a total they
//!   contributed to; in a small cohort a single worker is a large fraction
//!   of the sum and effectively grades its own work.
//!
//! Integer-only: this runs in the runtime.

use sp_std::vec::Vec;

/// Full marks. A worker pulling with the consensus at typical cohort
/// magnitude scores about this.
pub const ALIGNMENT_SCALE: i32 = 10_000;

/// Per-participant alignment in basis points, clamped to ±10_000.
///
/// `sketches[i]` is participant *i*'s opened coordinates, in derivation
/// order, all the same length. `cap_multiple_x100` bounds how far one
/// coordinate may dominate: the per-coordinate clamp is that multiple of the
/// cohort's median absolute opened value.
///
/// Returns an empty vec for a ragged or empty cohort — a caller must not
/// read that as "everyone scored zero".
pub fn alignment_bps(sketches: &[&[i128]], cap_multiple_x100: u32) -> Vec<i32> {
    if sketches.is_empty() {
        return Vec::new();
    }
    let dim = sketches[0].len();
    if dim == 0 || sketches.iter().any(|sketch| sketch.len() != dim) {
        return Vec::new();
    }

    // Per-coordinate totals, computed once. `saturating_add` rather than
    // wrapping: a saturated total still has the right SIGN, which is all the
    // leave-one-out step reads, whereas a wrapped one flips it and would
    // score an honest worker as adversarial.
    let mut aggregate = sp_std::vec![0i128; dim];
    for sketch in sketches {
        for (coord, value) in sketch.iter().enumerate() {
            aggregate[coord] = aggregate[coord].saturating_add(*value);
        }
    }

    let cap = coordinate_cap(sketches, cap_multiple_x100);

    let mut raw: Vec<i128> = Vec::with_capacity(sketches.len());
    for sketch in sketches {
        let mut total: i128 = 0;
        for (coord, value) in sketch.iter().enumerate() {
            // LEAVE-ONE-OUT: remove this worker's own contribution before
            // reading the consensus direction, so it cannot grade itself.
            let loo = aggregate[coord].saturating_sub(*value);
            let direction = match loo.signum() {
                0 => continue, // peers cancel out here; no direction to agree with
                s => s,
            };
            total = total.saturating_add((*value).clamp(-cap, cap).saturating_mul(direction));
        }
        raw.push(total);
    }

    // Cohort normalisation — NOT self-normalisation. This is what keeps a
    // tiny-but-correctly-directed update scoring below a full-magnitude one.
    let mut magnitudes: Vec<i128> = raw.iter().map(|value| value.saturating_abs()).collect();
    magnitudes.sort_unstable();
    let scale = magnitudes[magnitudes.len() / 2].max(1);

    raw.iter()
        .map(|value| {
            let scaled = value
                .saturating_mul(ALIGNMENT_SCALE as i128)
                .saturating_div(scale);
            scaled.clamp(-(ALIGNMENT_SCALE as i128), ALIGNMENT_SCALE as i128) as i32
        })
        .collect()
}

/// Per-coordinate clamp: `cap_multiple` × the cohort's median absolute
/// opened value, floored at 1.
///
/// Without a cap, one enormous coordinate decides the whole score, which is
/// both noisy for honest workers and a cheap lever for a dishonest one.
fn coordinate_cap(sketches: &[&[i128]], cap_multiple_x100: u32) -> i128 {
    let mut all: Vec<i128> = Vec::with_capacity(sketches.len().saturating_mul(sketches[0].len()));
    for sketch in sketches {
        for value in sketch.iter() {
            all.push(value.saturating_abs());
        }
    }
    all.sort_unstable();
    let median = all[all.len() / 2];
    median
        .saturating_mul(cap_multiple_x100 as i128)
        .saturating_div(100)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: u32 = 400; // 4x the cohort median magnitude

    fn refs(rows: &[Vec<i128>]) -> Vec<&[i128]> {
        rows.iter().map(|row| row.as_slice()).collect()
    }

    #[test]
    fn a_free_rider_scores_far_below_a_full_magnitude_worker() {
        // THE property S5 exists for. Worker 5 pulls in exactly the right
        // direction but at 1% magnitude — the cheapest possible way to look
        // useful. Under the first draft (self-normalised) it scored
        // identically to honest work.
        let mut rows: Vec<Vec<i128>> = (0..5)
            .map(|_| sp_std::vec![100i128, 200, -150, 300, -250, 180])
            .collect();
        rows.push(sp_std::vec![1i128, 2, -1, 3, -2, 1]);

        let scores = alignment_bps(&refs(&rows), CAP);
        let honest = scores[0];
        let free_rider = scores[5];
        assert!(honest > 5_000, "honest full-magnitude work must score high");
        assert!(
            free_rider * 10 < honest,
            "free-rider {free_rider} must score far below honest {honest}",
        );
    }

    #[test]
    fn a_zero_update_scores_zero() {
        let mut rows: Vec<Vec<i128>> = (0..5)
            .map(|_| sp_std::vec![100i128, 200, -150, 300])
            .collect();
        rows.push(sp_std::vec![0i128; 4]);
        assert_eq!(alignment_bps(&refs(&rows), CAP)[5], 0);
    }

    #[test]
    fn a_poisoning_update_scores_negative() {
        // Pulling AGAINST the consensus must be distinguishable from doing
        // nothing, or a poisoner is priced the same as an idler.
        let mut rows: Vec<Vec<i128>> = (0..5)
            .map(|_| sp_std::vec![100i128, 200, -150, 300])
            .collect();
        rows.push(sp_std::vec![-100i128, -200, 150, -300]);
        let scores = alignment_bps(&refs(&rows), CAP);
        assert!(scores[5] < 0, "expected negative, got {}", scores[5]);
        assert!(scores[0] > 0);
    }

    #[test]
    fn scoring_is_leave_one_out_not_self_referential() {
        // With a 2-worker cohort, an aggregate INCLUDING the worker is
        // dominated by that worker, so a self-referential score would rate a
        // poisoner positively — it agrees with a sum it dominates.
        let rows: Vec<Vec<i128>> = sp_std::vec![
            sp_std::vec![100i128, 100, 100, 100],
            sp_std::vec![-100i128, -100, -100, -100],
        ];
        let scores = alignment_bps(&refs(&rows), CAP);
        // Each is the other's entire "consensus", so they disagree
        // symmetrically. What matters is that neither is scored positively
        // for agreeing with itself.
        assert!(scores[0] < 0 && scores[1] < 0, "got {scores:?}");
    }

    #[test]
    fn a_full_magnitude_aligned_worker_scores_about_full_marks() {
        let rows: Vec<Vec<i128>> = (0..6)
            .map(|_| sp_std::vec![100i128, 200, -150, 300, -250])
            .collect();
        let scores = alignment_bps(&refs(&rows), CAP);
        for score in &scores {
            assert!(
                (*score - ALIGNMENT_SCALE).abs() <= 100,
                "identical honest workers should all score ~10000, got {scores:?}",
            );
        }
    }

    #[test]
    fn one_enormous_coordinate_cannot_buy_the_score() {
        // Without the per-coordinate clamp, a single huge coordinate decides
        // everything — a cheap lever for a worker that is otherwise idle.
        let mut rows: Vec<Vec<i128>> = (0..5)
            .map(|_| sp_std::vec![100i128, 200, -150, 300, -250])
            .collect();
        rows.push(sp_std::vec![10_000_000i128, 0, 0, 0, 0]);
        let scores = alignment_bps(&refs(&rows), CAP);
        assert!(
            scores[5] < scores[0],
            "spiked worker {} must not outscore honest {}",
            scores[5],
            scores[0],
        );
    }

    #[test]
    fn a_ragged_or_empty_cohort_returns_nothing() {
        // Distinguishable from "everyone scored zero", which a caller must
        // not treat as a valid scoring of the round.
        assert!(alignment_bps(&[], CAP).is_empty());
        let ragged: Vec<Vec<i128>> =
            sp_std::vec![sp_std::vec![1i128, 2, 3], sp_std::vec![1i128, 2]];
        assert!(alignment_bps(&refs(&ragged), CAP).is_empty());
    }

    #[test]
    fn saturation_degrades_to_neutral_never_to_adversarial() {
        // A WRAPPING aggregate would invert the consensus sign and score
        // honest workers as poisoners — a reward penalty caused by
        // arithmetic. Saturating instead collapses the leave-one-out
        // difference to zero, so these workers score NEUTRAL.
        //
        // Neutral is the correct degradation, and worth stating: it is not
        // "correct scoring at extreme magnitude", it is "no signal". Real
        // sketch values are bounded far below this by the task's
        // `max_l2_norm_quantized`, so this is a safety floor, not a
        // regime the network operates in.
        let rows: Vec<Vec<i128>> = (0..5).map(|_| sp_std::vec![i128::MAX; 4]).collect();
        let scores = alignment_bps(&refs(&rows), CAP);
        assert!(
            scores.iter().all(|score| *score >= 0),
            "saturation must never score agreeing workers as adversarial, got {scores:?}",
        );
    }
}
