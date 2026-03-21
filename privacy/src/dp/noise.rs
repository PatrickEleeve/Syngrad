pub fn clip_scalar(value: f64, max_norm: f64) -> f64 {
    if max_norm <= 0.0 {
        return 0.0;
    }
    value.clamp(-max_norm, max_norm)
}

pub fn calibrate_gaussian_sigma(max_norm: f64, epsilon: f64, delta: f64) -> f64 {
    if epsilon <= 0.0 || !(0.0..1.0).contains(&delta) {
        return f64::INFINITY;
    }
    let sensitivity = max_norm.max(1e-9);
    (2.0 * (1.25 / delta).ln()).sqrt() * sensitivity / epsilon
}
