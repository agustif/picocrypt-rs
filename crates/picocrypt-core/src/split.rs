#[derive(Debug, Clone)]
pub struct SplitPlan {
    pub chunk_size: u64,
    pub by_count: Option<u32>,
}
