use reed_solomon_erasure::galois_8::ReedSolomon;

pub struct RsConfig {
    pub enabled: bool,
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl Default for RsConfig {
    fn default() -> Self {
        Self { enabled: false, data_shards: 128, parity_shards: 8 }
    }
}

pub struct RsCodec {
    #[allow(dead_code)]
    rs: ReedSolomon,
}

impl RsCodec {
    #[must_use]
    pub fn new(cfg: &RsConfig) -> Option<Self> {
        if !cfg.enabled { return None; }
        Some(Self { rs: ReedSolomon::new(cfg.data_shards, cfg.parity_shards).ok()? })
    }
}
