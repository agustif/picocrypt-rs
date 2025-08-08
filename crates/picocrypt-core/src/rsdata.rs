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

    #[must_use]
    pub fn encode_bytes(&self, data: &[u8]) -> Vec<u8> { encode_frame(&self.rs, data) }

    /// # Panics
    /// Panics if RS instance cannot be reconstructed (should not happen with valid params).
    #[must_use]
    pub fn parser(&self) -> RsFrameParser {
        let rs = ReedSolomon::new(self.rs.data_shard_count(), self.rs.parity_shard_count()).expect("rs new");
        RsFrameParser::new(rs)
    }
}

/// Encode a frame with Reed–Solomon parity.
///
/// # Panics
/// Panics if encoding fails due to invalid RS parameters.
pub fn encode_frame(rs: &ReedSolomon, data: &[u8]) -> Vec<u8> {
    let k = rs.data_shard_count();
    let m = rs.parity_shard_count();
    let shard_size = data.len().div_ceil(k);
    let total_shards = k + m;
    let mut shards: Vec<Vec<u8>> = (0..total_shards).map(|_| vec![0u8; shard_size]).collect();
    // fill data shards
    for (i, chunk) in data.chunks(shard_size).enumerate() {
        shards[i][..chunk.len()].copy_from_slice(chunk);
    }
    rs.encode(&mut shards).expect("rs encode");
    let mut out = Vec::with_capacity(8 + total_shards * shard_size);
    let len_u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&(u32::try_from(shard_size).unwrap_or(u32::MAX)).to_be_bytes());
    for s in shards { out.extend_from_slice(&s); }
    out
}

pub struct RsFrameParser {
    pub rs: ReedSolomon,
    buf: Vec<u8>,
}

impl RsFrameParser {
    pub fn new(rs: ReedSolomon) -> Self { Self { rs, buf: Vec::new() } }
    /// # Panics
    /// Panics if RS reconstruction fails due to invalid shard data.
    pub fn push_and_decode(&mut self, input: &[u8], output: &mut Vec<u8>) {
        self.buf.extend_from_slice(input);
        loop {
            if self.buf.len() < 4 { break; }
            let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            let k = self.rs.data_shard_count();
            let m = self.rs.parity_shard_count();
            let shard_size = len.div_ceil(k);
            let total = (k + m) * shard_size;
            if self.buf.len() < 4 + total { break; }
            let mut shards: Vec<Vec<u8>> = (0..k + m).map(|_| vec![0u8; shard_size]).collect();
            let mut off = 4;
            for s in shards.iter_mut().take(k + m) {
                s.copy_from_slice(&self.buf[off..off + shard_size]);
                off += shard_size;
            }
            self.buf.drain(0..off);
            let mut shard_opts: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
            self.rs.reconstruct(&mut shard_opts).expect("rs reconstruct");
            for s in shard_opts.iter().take(k).flatten() { output.extend_from_slice(s); }
            output.truncate(output.len() - (k * shard_size - len));
        }
    }
}

#[must_use]
pub fn frame_size_from_prefix(rs: &ReedSolomon, buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 { return None; }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let shard_size = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let k = rs.data_shard_count();
    let m = rs.parity_shard_count();
    Some(8 + (k + m) * shard_size)
}

pub fn decode_frame(rs: &ReedSolomon, frame: &[u8], output: &mut Vec<u8>) {
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    let shard_size = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    let k = rs.data_shard_count();
    let m = rs.parity_shard_count();
    let mut shards: Vec<Option<Vec<u8>>> = (0..k + m).map(|_| Some(vec![0u8; shard_size])).collect();
    let mut off = 8;
    for i in 0..k + m {
        if let Some(ref mut s) = shards[i] {
            s.copy_from_slice(&frame[off..off + shard_size]);
        }
        off += shard_size;
    }
    rs.reconstruct(&mut shards).expect("rs reconstruct");
    for i in 0..k { if let Some(ref s) = shards[i] { output.extend_from_slice(s); } }
    output.truncate(output.len() - (k * shard_size - len));
}
