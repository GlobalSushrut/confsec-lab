use conf_core::TransitionParams;
use rand::Rng;

pub trait ArenaPolicy {
    fn init_params(&self) -> TransitionParams;
    fn next_params(&mut self, current: &TransitionParams, reward: f32) -> TransitionParams;
}

pub struct SimpleBanditPolicy {
    pub epsilon: f32,
}

impl ArenaPolicy for SimpleBanditPolicy {
    fn init_params(&self) -> TransitionParams {
        TransitionParams {
            mapping_scale: 0.25,
            lambda: 1.0,
        }
    }

    fn next_params(&mut self, current: &TransitionParams, _reward: f32) -> TransitionParams {
        let mut rng = rand::thread_rng();
        if rng.gen::<f32>() < self.epsilon {
            TransitionParams {
                mapping_scale: (current.mapping_scale * 1.2).min(1.0),
                lambda: current.lambda * 1.01,
            }
        } else {
            TransitionParams {
                mapping_scale: current.mapping_scale,
                lambda: current.lambda,
            }
        }
    }
}
