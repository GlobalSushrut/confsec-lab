#[derive(Clone, Copy, Debug)]
pub struct ConfSecStats {
    pub syscall_counter: u64,
    pub exec_counter: u64,
}

impl ConfSecStats {
    pub fn as_vector(&self) -> Vec<f32> {
        vec![self.syscall_counter as f32, self.exec_counter as f32]
    }
}
