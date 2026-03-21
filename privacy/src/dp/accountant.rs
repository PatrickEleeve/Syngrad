#[derive(Clone, Debug, Default, PartialEq)]
pub struct RdpAccountant {
    epsilon_spent: f64,
    steps: u32,
}

impl RdpAccountant {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_step(&mut self, step_epsilon: f64) {
        self.steps += 1;
        self.epsilon_spent += step_epsilon.max(0.0);
    }

    pub fn epsilon_spent(&self) -> f64 {
        self.epsilon_spent
    }

    pub fn steps(&self) -> u32 {
        self.steps
    }
}
