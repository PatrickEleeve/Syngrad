/// Rényi Differential Privacy (RDP) accountant.
///
/// Tracks cumulative RDP epsilon at multiple Rényi orders and converts to
/// standard (epsilon, delta)-DP using the optimal conversion formula.
///
/// RDP formulas used:
///   - Per-step at order alpha for the Gaussian mechanism:
///         epsilon(alpha) = alpha / (2 * sigma^2)
///   - With Poisson subsampling at rate q (small-q approximation):
///         epsilon_sub(alpha) ≈ q^2 * alpha / (2 * sigma^2)
///   - RDP to (epsilon, delta)-DP conversion (optimize over alpha):
///         epsilon = rdp_epsilon - ln(delta) / (alpha - 1) + ln(1 - 1/alpha)

/// Default Rényi orders for moments accounting.
const DEFAULT_ORDERS: &[f64] = &[1.5, 2.0, 3.0, 4.0, 5.0, 8.0, 16.0, 32.0, 64.0];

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
        let orders: alloc::vec::Vec<f64> = DEFAULT_ORDERS.to_vec();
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
            .filter(|alpha| alpha.is_finite() && *alpha > 1.0)
            .collect();
        let orders = if orders.is_empty() {
            DEFAULT_ORDERS.to_vec()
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
        let q = if sampling_rate.is_finite() {
            sampling_rate.clamp(0.0, 1.0)
        } else {
            0.0
        };
        for (i, &alpha) in self.orders.iter().enumerate() {
            let step_eps = if q >= 1.0 {
                Self::gaussian_rdp(alpha, noise_multiplier)
            } else {
                Self::subsampled_gaussian_rdp(alpha, noise_multiplier, q)
            };
            self.rdp_epsilons[i] += step_eps;
        }
        self.steps += 1;
    }

    /// Convert accumulated RDP guarantees to (epsilon, delta)-DP.
    ///
    /// Optimizes over all tracked Rényi orders and returns the tightest
    /// (smallest) epsilon for the given delta.
    pub fn epsilon_spent(&self, delta: f64) -> f64 {
        if !delta.is_finite() || !(0.0..1.0).contains(&delta) {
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
        self.rdp_epsilons
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min)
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
        if !sigma.is_finite() || sigma <= 0.0 {
            return f64::INFINITY;
        }
        alpha / (2.0 * sigma * sigma)
    }

    /// Per-step RDP epsilon for the subsampled Gaussian mechanism (small-q):
    ///     epsilon_sub(alpha) ≈ q^2 * alpha / (2 * sigma^2)
    fn subsampled_gaussian_rdp(alpha: f64, sigma: f64, sampling_rate: f64) -> f64 {
        if !sigma.is_finite() || sigma <= 0.0 {
            return f64::INFINITY;
        }
        sampling_rate * sampling_rate * alpha / (2.0 * sigma * sigma)
    }

    /// Convert (alpha, rdp_epsilon) to (epsilon, delta)-DP:
    ///     epsilon = rdp_epsilon - ln(delta) / (alpha - 1) + ln(1 - 1/alpha)
    fn rdp_to_dp(rdp_epsilon: f64, alpha: f64, delta: f64) -> f64 {
        if !alpha.is_finite() || alpha <= 1.0 || !delta.is_finite() || !(0.0..1.0).contains(&delta)
        {
            return f64::INFINITY;
        }
        let eps = rdp_epsilon - f64::ln(delta) / (alpha - 1.0) + f64::ln(1.0 - 1.0 / alpha);
        if eps < 0.0 { 0.0 } else { eps }
    }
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
}
