//! Rényi Differential Privacy (RDP) accountant.
//!
//! Tracks cumulative RDP epsilon at multiple Rényi orders and converts to
//! standard (epsilon, delta)-DP using the optimal conversion formula.
//!
//! RDP formulas used:
//!   - Per-step at order alpha for the Gaussian mechanism:
//!     `epsilon(alpha) = alpha / (2 * sigma^2)`
//!   - With Poisson subsampling at rate q, the full integer-order binomial upper
//!     bound of Mironov et al. (2019) on the Rényi divergence of the Sampled
//!     Gaussian Mechanism (NOT the leading-order `q^2 * alpha / (2 sigma^2)`
//!     term, which under-counts privacy as q grows):
//!     `R_alpha <= 1/(alpha-1) * log( sum_{k=0}^{alpha} C(alpha,k)
//!                    (1-q)^{alpha-k} q^k exp((k^2-k)/(2 sigma^2)) )`
//!   - RDP to (epsilon, delta)-DP conversion (optimize over alpha):
//!     `epsilon = rdp_epsilon - ln(delta) / (alpha - 1) + ln(1 - 1/alpha)`

/// Maximum supported Rényi order alpha, matching `fl/flchain_fl/dp.py::MAX_SUPPORTED_ALPHA`.
/// Caps allocation size in `subsampled_gaussian_rdp` so untrusted orders cannot OOM.
pub const MAX_SUPPORTED_ALPHA: f64 = 512.0;

/// Default Rényi orders for moments accounting: the dense integer grid
/// `2..=64`, matching `fl/flchain_fl/dp.py::DEFAULT_ALPHAS`. Integer orders are
/// required for the closed-form subsampled-Gaussian binomial bound, and the
/// dense grid keeps the (epsilon, delta) conversion close to optimal while
/// guaranteeing cross-language parity with the Python accountant.
fn default_orders() -> alloc::vec::Vec<f64> {
    (2..=64).map(|a| a as f64).collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct RdpAccountant {
    orders: alloc::vec::Vec<f64>,
    rdp_epsilons: alloc::vec::Vec<f64>,
    steps: u32,
}

impl Default for RdpAccountant {
    fn default() -> Self {
        Self::new()
    }
}

impl RdpAccountant {
    pub fn new() -> Self {
        let orders = default_orders();
        let rdp_epsilons = alloc::vec![0.0; orders.len()];
        Self {
            orders,
            rdp_epsilons,
            steps: 0,
        }
    }

    pub fn with_orders(orders: alloc::vec::Vec<f64>) -> Self {
        let orders: alloc::vec::Vec<f64> = orders
            .into_iter()
            .filter(|alpha| alpha.is_finite() && *alpha > 1.0 && *alpha <= MAX_SUPPORTED_ALPHA)
            .collect();
        let orders = if orders.is_empty() {
            default_orders()
        } else {
            orders
        };
        let rdp_epsilons = alloc::vec![0.0; orders.len()];
        Self {
            orders,
            rdp_epsilons,
            steps: 0,
        }
    }

    /// Record one DP-SGD step and accumulate RDP epsilon.
    ///
    /// `noise_multiplier` is sigma (noise_std / clipping_norm).
    /// `sampling_rate` is Poisson subsampling rate q = batch_size / dataset_size.
    pub fn record_step(&mut self, noise_multiplier: f64, sampling_rate: f64) {
        // A non-finite or NON-POSITIVE sampling rate must fail CLOSED. Letting
        // q == 0 (or -0.0) through to `subsampled_gaussian_rdp` returns 0, so
        // the step contributes ZERO epsilon and vanishes from the privacy
        // accounting entirely — the opposite of what a corrupt input should do
        // (the sigma path already fails closed). q = 1 charges the full
        // unsubsampled Gaussian cost for the step. Matches
        // `fl/flchain_fl/dp.py::RDPAccountant._normalize_sampling_rate`.
        let q = if sampling_rate.is_finite() && sampling_rate > 0.0 {
            sampling_rate.min(1.0)
        } else {
            1.0
        };
        for (i, &alpha) in self.orders.iter().enumerate() {
            let step_eps = if q >= 1.0 {
                Self::gaussian_rdp(alpha, noise_multiplier)
            } else {
                Self::subsampled_gaussian_rdp(alpha, noise_multiplier, q)
            };
            if !step_eps.is_finite() {
                self.rdp_epsilons[i] = f64::INFINITY;
            } else {
                self.rdp_epsilons[i] += step_eps.max(0.0);
            }
        }
        self.steps = self.steps.saturating_add(1);
    }

    /// Convert accumulated RDP guarantees to (epsilon, delta)-DP.
    ///
    /// Optimizes over all tracked Rényi orders and returns the tightest
    /// (smallest) epsilon for the given delta.
    pub fn epsilon_spent(&self, delta: f64) -> f64 {
        if !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
            return f64::INFINITY;
        }
        self.orders
            .iter()
            .zip(&self.rdp_epsilons)
            .map(|(&alpha, &rdp_eps)| Self::rdp_to_dp(rdp_eps, alpha, delta))
            .fold(f64::INFINITY, f64::min)
    }

    /// Legacy API: total raw RDP epsilon at the tightest order (no delta conversion).
    pub fn raw_rdp_epsilon(&self) -> f64 {
        let mut best = f64::INFINITY;
        for &eps in &self.rdp_epsilons {
            if eps.is_finite() && eps < best {
                best = eps;
            }
        }
        best
    }

    pub fn steps(&self) -> u32 {
        self.steps
    }

    // ------------------------------------------------------------------
    // Internal formulas
    // ------------------------------------------------------------------

    /// Per-step RDP epsilon at order alpha for the Gaussian mechanism:
    ///     epsilon(alpha) = alpha / (2 * sigma^2)
    fn gaussian_rdp(alpha: f64, sigma: f64) -> f64 {
        if !alpha.is_finite()
            || alpha <= 1.0
            || alpha > MAX_SUPPORTED_ALPHA
            || !sigma.is_finite()
            || sigma <= 0.0
        {
            return f64::INFINITY;
        }
        let two_sigma_sq = 2.0 * sigma * sigma;
        if two_sigma_sq == 0.0 {
            return f64::INFINITY;
        }
        let rdp = alpha / two_sigma_sq;
        if !rdp.is_finite() {
            f64::INFINITY
        } else {
            rdp.max(0.0)
        }
    }

    /// Per-step RDP epsilon for the subsampled Gaussian mechanism via the full
    /// Mironov et al. (2019) integer-order binomial bound, reformulated without
    /// catastrophic cancellation at small sampling rates:
    ///
    /// Since `sum_{k=0}^{alpha} C(alpha, k) (1-q)^{alpha-k} q^k = 1` and the
    /// `k = 0, 1` terms have `k^2 - k = 0`, subtracting 1 term-by-term yields
    ///
    /// ```text
    /// A_alpha = 1 + sum_{k=2}^{alpha} C(alpha, k) (1-q)^{alpha-k} q^k
    ///               * expm1((k^2 - k) / (2 sigma^2))
    /// ```
    ///
    /// Every `k >= 2` term is strictly non-negative, and `ln(A_alpha)` is
    /// evaluated via `ln_1p` from the log-sum-exp of the `k >= 2` terms,
    /// eliminating the `1 - 1` cancellation that otherwise causes negative
    /// drift when `q <= 1e-8`.
    fn subsampled_gaussian_rdp(alpha: f64, sigma: f64, sampling_rate: f64) -> f64 {
        if !alpha.is_finite()
            || alpha <= 1.0
            || alpha > MAX_SUPPORTED_ALPHA
            || !sigma.is_finite()
            || sigma <= 0.0
        {
            return f64::INFINITY;
        }
        let q = sampling_rate;
        if q <= 0.0 {
            return 0.0;
        }
        if q >= 1.0 {
            return Self::gaussian_rdp(alpha, sigma);
        }

        // The closed-form bound is defined for integer orders; round up (RDP is
        // monotonic in the order, so this stays an upper bound) and clamp to
        // [2, MAX_SUPPORTED_ALPHA].
        let a_int: usize = if alpha.fract() == 0.0 {
            alpha as usize
        } else {
            alpha.ceil() as usize
        };
        let a_int = a_int.clamp(2, MAX_SUPPORTED_ALPHA as usize);

        let log_q = q.ln();
        let log_1mq = (-q).ln_1p(); // ln(1 - q)
        let two_sigma_sq = 2.0 * sigma * sigma;
        if two_sigma_sq == 0.0 {
            return f64::INFINITY;
        }

        // Precompute ln-factorials 0..=a_int so each binomial is O(1).
        let mut ln_fact = alloc::vec![0.0f64; a_int + 1];
        for i in 2..=a_int {
            ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
        }

        let mut log_terms = alloc::vec::Vec::with_capacity(a_int - 1);
        for k in 2..=a_int {
            let log_binom = ln_fact[a_int] - ln_fact[k] - ln_fact[a_int - k];
            let kk = k as f64;
            let exponent = (kk * kk - kk) / two_sigma_sq;
            if exponent == 0.0 {
                continue;
            }
            // For exponent > 40, exp(-exponent) < 5e-18 < f64::EPSILON, so
            // ln(exp(exponent) - 1) == exponent to full f64 precision without
            // overflowing exp_m1() when exponent > 709.
            let log_expm1 = if exponent > 40.0 {
                exponent
            } else {
                exponent.exp_m1().ln()
            };
            let log_term = log_binom + (a_int - k) as f64 * log_1mq + kk * log_q + log_expm1;
            log_terms.push(log_term);
        }

        if log_terms.is_empty() {
            return 0.0;
        }

        let log_s = log_sum_exp(&log_terms);
        if !log_s.is_finite() {
            return if log_s == f64::NEG_INFINITY {
                0.0
            } else {
                f64::INFINITY
            };
        }

        // Compute ln(1 + exp(log_s)) without overflow or cancellation.
        let log_a = if log_s <= 0.0 {
            log_s.exp().ln_1p()
        } else {
            log_s + (-log_s).exp().ln_1p()
        };
        let rdp = log_a / (a_int as f64 - 1.0);
        if !rdp.is_finite() {
            f64::INFINITY
        } else {
            rdp.max(0.0)
        }
    }

    /// Convert (alpha, rdp_epsilon) to (epsilon, delta)-DP:
    ///     epsilon = rdp_epsilon - ln(delta) / (alpha - 1) + ln(1 - 1/alpha)
    fn rdp_to_dp(rdp_epsilon: f64, alpha: f64, delta: f64) -> f64 {
        if !rdp_epsilon.is_finite()
            || rdp_epsilon < 0.0
            || !alpha.is_finite()
            || alpha <= 1.0
            || !delta.is_finite()
            || delta <= 0.0
            || delta >= 1.0
        {
            return f64::INFINITY;
        }
        let eps = rdp_epsilon - f64::ln(delta) / (alpha - 1.0) + f64::ln(1.0 - 1.0 / alpha);
        if !eps.is_finite() {
            return f64::INFINITY;
        }
        if eps < 0.0 { 0.0 } else { eps }
    }
}

/// Numerically stable `log(sum(exp(values)))`. Fails closed to `+inf` on `NaN`.
fn log_sum_exp(values: &[f64]) -> f64 {
    let mut m = f64::NEG_INFINITY;
    for &v in values {
        if v.is_nan() {
            return f64::INFINITY;
        }
        if v > m {
            m = v;
        }
    }
    if m == f64::NEG_INFINITY {
        return f64::NEG_INFINITY;
    }
    if m == f64::INFINITY {
        return f64::INFINITY;
    }
    let mut total = 0.0;
    for &v in values {
        total += (v - m).exp();
    }
    m + total.ln()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rdp_tighter_than_basic_composition() {
        let mut acc = RdpAccountant::new();
        // 100 steps with sigma=1.0, full-batch
        for _ in 0..100 {
            acc.record_step(1.0, 1.0);
        }
        let eps = acc.epsilon_spent(1e-5);
        assert!(eps.is_finite());
        assert!(eps > 0.0);
        // RDP conversion at optimal alpha should be finite and reasonable
        // (exact value depends on the conversion formula, not basic sum)
        assert!(eps < 200.0, "epsilon should be bounded, got {eps}");
    }

    #[test]
    fn test_subsampling_amplification() {
        let mut full = RdpAccountant::new();
        let mut subsampled = RdpAccountant::new();
        full.record_step(1.0, 1.0);
        subsampled.record_step(1.0, 0.01);
        let eps_full = full.epsilon_spent(1e-5);
        let eps_sub = subsampled.epsilon_spent(1e-5);
        assert!(eps_sub < eps_full, "subsampling should reduce epsilon");
    }

    #[test]
    fn test_invalid_inputs_do_not_produce_nan_epsilon() {
        let mut acc = RdpAccountant::with_orders(vec![f64::NAN, 1.0, 2.0]);
        acc.record_step(f64::NAN, f64::NAN);
        assert!(acc.epsilon_spent(f64::NAN).is_infinite());
        assert!(!acc.epsilon_spent(1e-5).is_nan());
    }

    #[test]
    fn test_zero_and_negative_zero_delta_fail_closed() {
        let mut acc = RdpAccountant::new();
        acc.record_step(1.0, 0.1);
        for bad_delta in [0.0, -0.0, -1e-5, 1.0, 2.0, f64::NAN, f64::INFINITY] {
            let eps = acc.epsilon_spent(bad_delta);
            assert!(
                eps.is_infinite() && eps.is_sign_positive(),
                "delta={bad_delta:?} must return +inf, got {eps:?}"
            );
            let direct = RdpAccountant::rdp_to_dp(0.5, 2.0, bad_delta);
            assert!(
                direct.is_infinite() && direct.is_sign_positive(),
                "rdp_to_dp delta={bad_delta:?} must return +inf, got {direct:?}"
            );
        }
    }

    #[test]
    fn test_huge_alpha_is_filtered_and_cannot_oom() {
        let acc = RdpAccountant::with_orders(vec![1e18, 1e9, 513.0, MAX_SUPPORTED_ALPHA + 1.0]);
        // All out-of-range orders are filtered out, falling back to default_orders().
        assert_eq!(acc.orders, default_orders());

        // Direct internal call with oversized alpha fails closed without allocating.
        assert!(RdpAccountant::subsampled_gaussian_rdp(1e18, 1.0, 0.1).is_infinite());
        assert!(RdpAccountant::gaussian_rdp(1e18, 1.0).is_infinite());

        // Order exactly at MAX_SUPPORTED_ALPHA is accepted.
        let mut boundary = RdpAccountant::with_orders(vec![MAX_SUPPORTED_ALPHA]);
        assert_eq!(boundary.orders, vec![MAX_SUPPORTED_ALPHA]);
        boundary.record_step(2.0, 0.01);
        assert!(boundary.epsilon_spent(1e-5).is_finite());
    }

    #[test]
    fn test_tiny_sampling_rates_are_non_negative_and_accurate() {
        for q in [1e-8_f64, 1e-12] {
            for sigma in [0.8_f64, 1.1, 4.0] {
                let mut acc = RdpAccountant::new();
                acc.record_step(sigma, q);
                for (&alpha, &rdp) in acc.orders.iter().zip(&acc.rdp_epsilons) {
                    assert!(
                        rdp.is_finite() && rdp > 0.0,
                        "sigma={sigma} q={q} alpha={alpha}: expected positive finite rdp, got {rdp:?}"
                    );
                }
                // For alpha = 2, the exact closed-form Mironov bound is
                // ln(1 + q^2 * (exp(1 / sigma^2) - 1)).
                let exact_a2 = (q * q * (1.0 / (sigma * sigma)).exp_m1()).ln_1p();
                let got_a2 = RdpAccountant::subsampled_gaussian_rdp(2.0, sigma, q);
                let rel_err = (got_a2 - exact_a2).abs() / exact_a2;
                assert!(
                    rel_err < 1e-12,
                    "sigma={sigma} q={q}: got {got_a2:e} vs exact {exact_a2:e} (rel_err={rel_err:e})"
                );
            }
        }
    }

    #[test]
    fn test_tiny_sigma_underflowing_two_sigma_sq_fails_closed() {
        // sigma = 1e-200 makes 2*sigma^2 underflow to 0.0; must fail closed to +inf, not NaN.
        let rdp_sub = RdpAccountant::subsampled_gaussian_rdp(4.0, 1e-200, 0.1);
        assert!(rdp_sub.is_infinite() && rdp_sub.is_sign_positive());
        let rdp_gauss = RdpAccountant::gaussian_rdp(4.0, 1e-200);
        assert!(rdp_gauss.is_infinite() && rdp_gauss.is_sign_positive());
    }

    #[test]
    fn test_log_sum_exp_and_rdp_to_dp_fail_closed_on_nan() {
        assert!(log_sum_exp(&[0.0, f64::NAN, 1.0]).is_infinite());
        assert!(RdpAccountant::rdp_to_dp(f64::NAN, 2.0, 1e-5).is_infinite());
        assert!(RdpAccountant::rdp_to_dp(f64::INFINITY, 2.0, 1e-5).is_infinite());
        assert!(RdpAccountant::rdp_to_dp(-0.1, 2.0, 1e-5).is_infinite());
    }

    #[test]
    fn test_steps_saturates_at_u32_max() {
        let mut acc = RdpAccountant::new();
        acc.steps = u32::MAX;
        acc.record_step(1.0, 0.5);
        assert_eq!(acc.steps(), u32::MAX);
    }

    #[test]
    fn test_negative_sampling_rate_fails_closed() {
        let mut negative = RdpAccountant::new();
        negative.record_step(1.0, -0.5);
        let mut full = RdpAccountant::new();
        full.record_step(1.0, 1.0);
        // A negative sampling rate must fail closed (charged at the full
        // unsubsampled q = 1 Gaussian cost, like NaN), not clamp to 0 and
        // vanish from the privacy accounting.
        assert_eq!(negative.rdp_epsilons, full.rdp_epsilons);
    }

    #[test]
    fn test_zero_sampling_rate_fails_closed() {
        let mut full = RdpAccountant::new();
        full.record_step(1.0, 1.0);
        // q = 0 (including -0.0, which compares equal to 0.0) used to slip
        // through the clamp and reach `subsampled_gaussian_rdp` as q = 0,
        // which returned 0 — a free step. It must fail closed and be charged
        // the full unsubsampled q = 1 Gaussian cost.
        for rate in [0.0f64, -0.0] {
            let mut acc = RdpAccountant::new();
            acc.record_step(1.0, rate);
            assert_eq!(
                acc.rdp_epsilons, full.rdp_epsilons,
                "sampling_rate {rate} must be charged as q = 1"
            );
        }
    }

    #[test]
    fn test_binomial_bound_exceeds_leading_order_term() {
        // The full Mironov bound must be >= the old leading-order approximation
        // q^2 * alpha / (2 sigma^2) it replaces (it previously under-counted).
        let sigma = 1.1;
        let q = 0.2;
        for &alpha in &[2.0f64, 4.0, 8.0, 16.0] {
            let full = RdpAccountant::subsampled_gaussian_rdp(alpha, sigma, q);
            let leading = q * q * alpha / (2.0 * sigma * sigma);
            assert!(
                full >= leading - 1e-12,
                "alpha={alpha}: full {full} should be >= leading {leading}"
            );
        }
    }

    #[test]
    fn test_subsampled_collapses_to_gaussian_at_q_one() {
        let sigma = 1.3;
        for &alpha in &[2.0f64, 5.0, 16.0] {
            let sub = RdpAccountant::subsampled_gaussian_rdp(alpha, sigma, 1.0);
            let gauss = RdpAccountant::gaussian_rdp(alpha, sigma);
            assert!(
                (sub - gauss).abs() < 1e-9,
                "alpha={alpha}: {sub} vs {gauss}"
            );
        }
    }
}
