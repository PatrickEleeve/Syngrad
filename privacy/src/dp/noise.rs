pub fn clip_scalar(value: f64, max_norm: f64) -> f64 {
    if !max_norm.is_finite() || max_norm <= 0.0 {
        return 0.0;
    }
    if value.is_nan() {
        return 0.0;
    }
    value.clamp(-max_norm, max_norm)
}

pub fn calibrate_gaussian_sigma(max_norm: f64, epsilon: f64, delta: f64) -> f64 {
    // The classical Dwork & Roth Gaussian mechanism bound requires
    // epsilon in (0, 1] and strict delta in (0, 1).
    if !max_norm.is_finite()
        || max_norm <= 0.0
        || !epsilon.is_finite()
        || epsilon <= 0.0
        || epsilon > 1.0
        || !delta.is_finite()
        || delta <= 0.0
        || delta >= 1.0
    {
        return f64::INFINITY;
    }
    let sensitivity = max_norm;
    let sigma = (2.0 * (1.25 / delta).ln()).sqrt() * sensitivity / epsilon;
    if !sigma.is_finite() || sigma <= 0.0 {
        return f64::INFINITY;
    }
    sigma
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_scalar_handles_non_finite_inputs() {
        assert_eq!(clip_scalar(f64::NAN, 1.0), 0.0);
        assert_eq!(clip_scalar(5.0, f64::NAN), 0.0);
        assert_eq!(clip_scalar(f64::INFINITY, 2.0), 2.0);
    }

    #[test]
    fn gaussian_sigma_rejects_invalid_parameters() {
        assert!(calibrate_gaussian_sigma(f64::NAN, 1.0, 1e-5).is_infinite());
        assert!(calibrate_gaussian_sigma(1.0, f64::NAN, 1e-5).is_infinite());
        assert!(calibrate_gaussian_sigma(1.0, 1.0, 1.0).is_infinite());

        // Strict delta in (0, 1): 0.0 and -0.0 must fail closed to INFINITY, never NaN.
        for bad_delta in [0.0, -0.0, -1e-5, 1.0, 1.5, f64::NAN, f64::INFINITY] {
            let sigma = calibrate_gaussian_sigma(1.0, 1.0, bad_delta);
            assert!(
                sigma.is_infinite() && sigma.is_sign_positive(),
                "expected +inf for delta={bad_delta:?}, got {sigma:?}"
            );
        }

        // Classical Gaussian formula requires epsilon in (0, 1].
        for bad_eps in [0.0, -0.0, -1.0, 1.01, 10.0, f64::INFINITY] {
            let sigma = calibrate_gaussian_sigma(1.0, bad_eps, 1e-5);
            assert!(
                sigma.is_infinite() && sigma.is_sign_positive(),
                "expected +inf for epsilon={bad_eps:?}, got {sigma:?}"
            );
        }

        // Valid parameters at boundary epsilon = 1.0 return finite positive sigma.
        let valid = calibrate_gaussian_sigma(1.0, 1.0, 1e-5);
        assert!(valid.is_finite() && valid > 0.0);
    }
}
