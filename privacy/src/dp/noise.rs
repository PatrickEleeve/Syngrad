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
    if !max_norm.is_finite()
        || max_norm <= 0.0
        || !epsilon.is_finite()
        || epsilon <= 0.0
        || !delta.is_finite()
        || !(0.0..1.0).contains(&delta)
    {
        return f64::INFINITY;
    }
    let sensitivity = max_norm;
    (2.0 * (1.25 / delta).ln()).sqrt() * sensitivity / epsilon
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
    }
}
