//! Conservative on-chain DP budget accounting (M7).
//!
//! The chain enforces a coarse ceiling on the budget charge implied by each
//! worker's declared Gaussian policy. The formula deliberately ignores
//! subsampling amplification, so it upper-bounds the epsilon projection for a
//! matching, actually executed mechanism at every declared
//! `sample_rate_milli`. Neither this counter nor the policy commitment proves
//! that the worker executed DP-SGD or applied the declared noise. The Python
//! `RDPAccountant` provides a local RDP projection, potentially tighter when
//! subsampling applies.
//!
//! Formula (documented in docs/PRIVACY.md "On-chain DP budget"):
//!
//! For `k` Gaussian-mechanism steps at noise multiplier `sigma`, the zCDP
//! parameter is `rho = k / (2 * sigma^2)` and the standard zCDP→(eps, delta)
//! conversion gives
//!
//! ```text
//! eps <= rho + 2 * sqrt(rho * ln(1/delta))
//! ```
//!
//! with `delta` fixed at 1e-5 (`ln(1e5) = 11.5129... <= 11.513`). All
//! arithmetic is integer, in milli-units, with every rounding step upward:
//!
//! ```text
//! rho_milli = ceil(1000 * k * S^2 / (2 * sigma_q^2))    S = 1e6 (sigma scale)
//! eps_milli = rho_milli + 2 * ceil(sqrt(rho_milli * 11513))
//! ```

/// Fixed-point scale of `dp_sigma_quantized`
/// (`fl/flchain_fl/vss_prover.py::DP_SIGMA_QUANT_SCALE`).
pub const DP_SIGMA_QUANT_SCALE: u128 = 1_000_000;

/// `ceil(1000 * ln(1e5))` — the milli-scaled `ln(1/delta)` for the fixed
/// on-chain `delta = 1e-5`.
pub const LN_INV_DELTA_MILLI: u128 = 11_513;

/// Ceiling integer square root for u128.
fn isqrt_ceil(value: u128) -> u128 {
    if value == 0 {
        return 0;
    }
    // Newton's method on the floor sqrt, then bump to the ceiling.
    let mut x = 1u128 << (value.ilog2() / 2 + 1);
    loop {
        let next = (x + value / x) / 2;
        if next >= x {
            break;
        }
        x = next;
    }
    if x * x >= value { x } else { x + 1 }
}

/// Conservative per-round declared-policy charge in milli-epsilon units for
/// `num_steps` Gaussian steps at quantized multiplier `dp_sigma_quantized`.
///
/// Returns `u64::MAX` for a zero declared sigma, so a chain with an enabled
/// budget rejects that policy outright. Saturates instead of overflowing.
pub fn round_epsilon_milli(dp_sigma_quantized: u64, num_steps: u32) -> u64 {
    if num_steps == 0 {
        return 0;
    }
    if dp_sigma_quantized == 0 {
        return u64::MAX;
    }
    let sigma_q = dp_sigma_quantized as u128;
    let numerator = 1_000u128
        .saturating_mul(num_steps as u128)
        .saturating_mul(DP_SIGMA_QUANT_SCALE)
        .saturating_mul(DP_SIGMA_QUANT_SCALE);
    let denominator = 2u128.saturating_mul(sigma_q).saturating_mul(sigma_q);
    let rho_milli = numerator.div_ceil(denominator);
    let eps_milli = rho_milli.saturating_add(
        2u128.saturating_mul(isqrt_ceil(rho_milli.saturating_mul(LN_INV_DELTA_MILLI))),
    );
    u64::try_from(eps_milli).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isqrt_ceil_is_a_ceiling() {
        assert_eq!(isqrt_ceil(0), 0);
        assert_eq!(isqrt_ceil(1), 1);
        assert_eq!(isqrt_ceil(2), 2);
        assert_eq!(isqrt_ceil(4), 2);
        assert_eq!(isqrt_ceil(5), 3);
        assert_eq!(isqrt_ceil(9), 3);
        assert_eq!(isqrt_ceil(10), 4);
        let big = u128::from(u64::MAX);
        let root = isqrt_ceil(big);
        assert!(root * root >= big);
        assert!((root - 1) * (root - 1) < big);
    }

    #[test]
    fn zero_sigma_is_infinite_spend() {
        assert_eq!(round_epsilon_milli(0, 1), u64::MAX);
    }

    #[test]
    fn zero_steps_spend_nothing() {
        assert_eq!(round_epsilon_milli(800_000, 0), 0);
    }

    #[test]
    fn monotone_in_steps_and_antitone_in_sigma() {
        let base = round_epsilon_milli(800_000, 60);
        assert!(round_epsilon_milli(800_000, 120) > base);
        assert!(round_epsilon_milli(1_600_000, 60) < base);
    }

    #[test]
    fn matches_documented_bound_for_reference_point() {
        // sigma = 0.8, k = 60: rho = 60 / (2 * 0.64) = 46.875 ->
        // rho_milli = 46_875; eps = rho + 2 sqrt(rho * ln(1e5))
        //           = 46.875 + 2 * 23.230... ~= 93.34.
        let eps = round_epsilon_milli(800_000, 60);
        assert_eq!(
            eps,
            46_875 + 2 * isqrt_ceil(46_875 * LN_INV_DELTA_MILLI) as u64
        );
        assert!(eps > 93_000 && eps < 94_000, "eps_milli = {eps}");
    }

    #[test]
    fn no_overflow_at_extremes() {
        assert_eq!(round_epsilon_milli(1, u32::MAX), u64::MAX);
        assert!(round_epsilon_milli(u64::MAX, 1) <= 1_000);
    }
}
