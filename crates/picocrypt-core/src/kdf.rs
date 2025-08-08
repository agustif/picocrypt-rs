#[derive(Debug, Clone, Copy)]
pub struct Argon2Params {
    pub passes: u32,
    pub mem_bytes: u32,
    pub lanes: u32,
}

impl Argon2Params {
    #[must_use]
    pub fn compat_v1_normal() -> Self {
        Self {
            passes: 4,
            mem_bytes: 1 << 30,
            lanes: 4,
        }
    }
    #[must_use]
    pub fn compat_v1_paranoid() -> Self {
        Self {
            passes: 8,
            mem_bytes: 1 << 30,
            lanes: 8,
        }
    }
}
