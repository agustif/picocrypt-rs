#[derive(Debug, Clone, Copy)]
pub enum Stage {
    Preparing,
    DerivingKey,
    Combining,
    Encrypting,
    Decrypting,
    Repairing,
    Writing,
    Splitting,
    Unzipping,
}

#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub stage: Stage,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub throughput_mib_s: f64,
    pub eta_secs: u64,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            stage: Stage::Preparing,
            bytes_done: 0,
            bytes_total: 0,
            throughput_mib_s: 0.0,
            eta_secs: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    Cancel,
}
